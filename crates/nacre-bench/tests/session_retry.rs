// The integration test owns its allocator. The production scorer forbids unsafe code.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null_mut;

use nacre_model::{Config, Weights};
use nacre_scorer::{
    Error, Mode, Projector, QuantizedWeights, Reason, Scorer, V, forward::ForwardPhase,
    jobs::STOPS, token_loss,
};
use nacre_scorer_cuda::{CudaProjector, benchmark::device_available};

thread_local! {
    static FAIL_SIZE: Cell<usize> = const { Cell::new(0) };
}

struct FailOnce;

#[global_allocator]
static ALLOCATOR: FailOnce = FailOnce;

// SAFETY: Delegate allocation and deallocation to System, except for one
// matching allocation on the test thread, which returns an allowed null.
unsafe impl GlobalAlloc for FailOnce {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if FAIL_SIZE
            .try_with(|size| {
                if size.get() == layout.size() {
                    size.set(0);
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false)
        {
            return null_mut();
        }
        // SAFETY: The caller supplied the allocation layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: All successful allocations came from System.
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn history_weights() -> Weights {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    for (name, index) in [
        ("embed_tokens.weight", 0),
        ("norm.weight", 0),
        ("norm.weight", 1),
        ("layers.0.input_layernorm.weight", 0),
        ("layers.0.self_attn.q_proj.weight", 0),
        ("layers.0.self_attn.k_proj.weight", 0),
        ("layers.0.self_attn.v_proj.weight", 0),
        ("layers.0.self_attn.q_conv1d.weight", 3),
        ("layers.0.self_attn.k_conv1d.weight", 3),
        ("layers.0.self_attn.v_conv1d.weight", 2),
        ("layers.0.self_attn.o_norm.weight", 0),
        ("layers.0.self_attn.o_proj.weight", 16),
    ] {
        weights.tensor_mut(name).unwrap()[index] = 1.0;
    }
    weights
}

fn generation_weights() -> Weights {
    let mut weights = history_weights();
    let head = weights.tensor_mut("lm_head.weight").unwrap();
    head[STOPS[0] as usize * 16] = 1.0;
    head[STOPS[1] as usize * 16 + 1] = 1.0;
    weights
}

fn check_generation_allocation_retry(scorer: &Scorer<impl Projector>, mode: Mode) {
    let (prompt, limit, size): (&[u32], u32, usize) = match mode {
        Mode::Greedy => (&[0], 12_347, 12_347 * size_of::<u32>()),
        Mode::Seeded(_) => (&[0, 0], 3, V * size_of::<u32>()),
    };
    let expected = scorer.generate(prompt, limit, mode).unwrap();
    if mode == Mode::Greedy {
        assert_eq!(expected.ids, [STOPS[0]]);
        assert_eq!(expected.reason, Reason::Stop);
    }

    let mut session = scorer.session().unwrap();
    let diagnostics = *session.diagnostics();
    FAIL_SIZE.set(size);
    let error = session.generate_turn(prompt, limit, mode);
    assert_eq!(FAIL_SIZE.replace(0), 0);
    assert_eq!(error, Err(Error::Allocation("buffer")));
    let position_after_failure = session.position();
    assert_eq!(*session.diagnostics(), diagnostics);
    let retried = session.generate_turn(prompt, limit, mode);
    assert_eq!((position_after_failure, retried), (0, Ok(expected)));
}

#[test]
fn sampling_mass_allocation_failure_leaves_prompt_unconsumed() {
    check_generation_allocation_retry(
        &Scorer::from_weights(&generation_weights()).unwrap(),
        Mode::Seeded([0; 32]),
    );
}

#[test]
fn generation_id_allocation_failure_leaves_prompt_unconsumed() {
    check_generation_allocation_retry(
        &Scorer::from_weights(&generation_weights()).unwrap(),
        Mode::Greedy,
    );
}

fn panic_weights() -> Weights {
    let mut weights = history_weights();
    weights.tensor_mut("lm_head.weight").unwrap()[1] = 1.0;
    weights
}

fn check_attention_unwind(scorer: &Scorer<impl Projector>) {
    let mut session = scorer.session().unwrap();
    let panic = catch_unwind(AssertUnwindSafe(|| {
        session.push_hidden_profiled(0, |layer, phase, _| {
            if layer == 0 && matches!(phase, ForwardPhase::Attention) {
                panic!("injected panic after the first attention cache update");
            }
        })
    }));
    assert!(panic.is_err());
    assert_eq!(session.position(), 0);

    let mut fresh = scorer.session().unwrap();
    let logits = fresh.push(0).unwrap();
    assert_eq!(
        (logits[0], token_loss(&logits, 0).unwrap()),
        (0, 51_326_602_525)
    );
    let retry = session
        .push(0)
        .map(|logits| (logits[0], token_loss(&logits, 0).unwrap()));
    assert_eq!(retry, Err(Error::Projection("invalidated forward cache")));
}

#[test]
fn caught_attention_panic_invalidates_session() {
    check_attention_unwind(&Scorer::from_weights(&panic_weights()).unwrap());
}

#[test]
#[ignore = "needs a CUDA device"]
fn cuda_scalar_session_retries() {
    const TEST: &str = "cuda_scalar_session_retries";
    if !device_available(0).unwrap() {
        println!(r#"{{"test":"{TEST}","skipped":"no_cuda_device"}}"#);
        return;
    }
    let strict_scorer = |weights: Weights| {
        let snapshot = QuantizedWeights::new(&weights).unwrap();
        let (projector, _) = CudaProjector::for_warm(&snapshot, 0, true).unwrap();
        Scorer::from_quantized_with_projector(snapshot, projector)
    };
    let scorer = strict_scorer(generation_weights());
    check_generation_allocation_retry(&scorer, Mode::Greedy);
    check_generation_allocation_retry(&scorer, Mode::Seeded([0; 32]));
    let stats = scorer.projector().take_warm_stats().unwrap().head_loss;
    assert!(stats.device_calls > 0);
    assert_eq!(
        stats.fallbacks + stats.rejected_fallbacks + stats.failed_device_calls,
        0
    );

    let scorer = strict_scorer(panic_weights());
    check_attention_unwind(&scorer);
    let stats = scorer.projector().take_warm_stats().unwrap().head_loss;
    assert_eq!(stats.device_calls, 1);
    assert_eq!(
        stats.fallbacks + stats.rejected_fallbacks + stats.failed_device_calls,
        0
    );
    println!(r#"{{"test":"{TEST}","cases":3}}"#);
}
