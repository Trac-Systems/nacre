//! Translate local selectors and check the exact checked parent before an effect.

use nacre_order::node::{At, Failure, Select};

use crate::failure::{Failure as InterfaceFailure, RefusalReason};

use super::{codec::Value, manifest::schema::Code};

pub(crate) fn read_code(error: &Failure) -> Code {
    match error {
        Failure::MissingData | Failure::Pending => Code::MissingData,
        Failure::Io(error)
        | Failure::Exam(nacre_exam::Error::Text(nacre_text::Error::Io(error)))
        | Failure::Model(nacre_store::Error::Io(error)) => {
            if let Some(error) = error
                .get_ref()
                .and_then(|error| error.downcast_ref::<Failure>())
            {
                read_code(error)
            } else {
                InterfaceFailure::classify_io(error).map_or_else(
                    || crate::failure::input_io_code(error),
                    InterfaceFailure::request_code,
                )
            }
        }
        Failure::DiskShortage { .. } => InterfaceFailure::StorageShort.request_code(),
        Failure::RateLimited => Code::LimitExceeded,
        Failure::CapacityPending(report) => {
            let reason = if report.has_headroom_measurements()
                && report.fit() == nacre_order::node::capacity::Fit::Short
            {
                RefusalReason::CapacityShort
            } else {
                RefusalReason::MeasurementUnavailable
            };
            InterfaceFailure::Refused(reason).request_code()
        }
        Failure::Unsupported => Code::Unsupported,
        Failure::NotFound => Code::NotFound,
        Failure::WrongBranch => Code::WrongBranch,
        Failure::WriterBusy | Failure::StagingCapacity(_) => Code::Busy,
        Failure::StaleCursor => Code::StaleCursor,
        _ => Code::Unverified,
    }
}

pub(crate) fn at(value: &Value) -> Result<At, Code> {
    let bad = Code::InvalidArgument;
    Ok(At {
        network: value.get("network").and_then(Value::as_u32).ok_or(bad)?,
        fork: value.get("fork").and_then(Value::as_u32).ok_or(bad)?,
        height: height(value.get("height").ok_or(bad)?)?,
        block_id: *blake3::Hash::from_hex(
            value.get("block_id").and_then(Value::as_str).ok_or(bad)?,
        )
        .map_err(|_| bad)?
        .as_bytes(),
    })
}

pub(crate) fn select(value: &Value) -> Result<Select, Code> {
    if let Some(point) = value.get("at") {
        Ok(Select::At(at(point)?))
    } else if let Some(number) = value.get("height") {
        Ok(Select::Height(height(number)?))
    } else if value.get("head") == Some(&Value::Bool(true)) {
        Ok(Select::Head)
    } else {
        Err(Code::InvalidArgument)
    }
}

fn height(value: &Value) -> Result<u64, Code> {
    value
        .as_str()
        .and_then(|height| height.parse().ok())
        .ok_or(Code::InvalidArgument)
}

pub(super) fn decimal_field(input: &Value, field: &str) -> Result<u64, Code> {
    height(input.get(field).ok_or(Code::InvalidArgument)?)
}

/// A required 32-byte ID field in lower-case hex.
pub(super) fn hash(input: &Value, field: &str) -> Result<nacre_codec::Hash, Code> {
    let text = input
        .get(field)
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    blake3::Hash::from_hex(text)
        .map(|id| *id.as_bytes())
        .map_err(|_| Code::InvalidArgument)
}

pub(crate) fn at_value(at: At) -> Value {
    Value::Object(
        [
            ("network", Value::Integer(at.network.into())),
            ("fork", Value::Integer(at.fork.into())),
            ("height", Value::String(at.height.to_string())),
            (
                "block_id",
                Value::String(blake3::Hash::from_bytes(at.block_id).to_hex().to_string()),
            ),
        ]
        .into_iter()
        .map(|(field, value)| (field.to_owned(), value))
        .collect(),
    )
}

pub(super) fn submitted_at(input: &Value) -> Result<Option<At>, Code> {
    input
        .get("at")
        .or_else(|| input.get("submit")?.get("at"))
        .map(at)
        .transpose()
}

pub(super) fn check_anchor(expected: Option<At>, current: Option<At>) -> Result<(), Code> {
    if current == expected {
        Ok(())
    } else {
        Err(Code::StaleReference)
    }
}

#[cfg(test)]
#[test]
fn writer_contention_and_staging_capacity_report_busy() {
    for error in [
        Failure::WriterBusy,
        Failure::StagingCapacity("distinct payload count"),
    ] {
        assert_eq!(
            crate::failure::with_request_refusal(|| read_code(&error)),
            (Code::Busy, None),
        );
    }
}

#[cfg(test)]
#[test]
fn missing_measurement_takes_precedence_over_a_measured_shortfall() {
    use nacre_order::node::capacity::{Filesystem, Report};

    for (available_memory, code, reason) in [
        (
            None,
            Code::Unavailable,
            RefusalReason::MeasurementUnavailable,
        ),
        (Some(1), Code::LimitExceeded, RefusalReason::CapacityShort),
    ] {
        let error = Failure::CapacityPending(Box::new(Report {
            categories: Default::default(),
            filesystems: vec![Filesystem::bytes_only(
                "/data".into(),
                0,
                2,
                Some(0),
                2,
                Some(1),
            )],
            retained_memory: 0,
            additional_memory: 1,
            available_memory,
            memory_shortfall: available_memory.map(|_| 0),
            inventory_complete: true,
        }));
        assert_eq!(
            crate::failure::with_request_refusal(|| read_code(&error)),
            (code, Some(reason)),
        );
    }
}
