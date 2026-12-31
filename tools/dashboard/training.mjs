// The training answers of the fake node. They are the ones a real node gave for
// the files in `training/`: the unit test
// `local::dashboard::tests::training::the_page_reads_what_the_loop_wrote`
// compares them and writes them again with NACRE_DASHBOARD_TRAINING.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const kept = readFileSync(new URL('./training/answers.json', import.meta.url), 'utf8');
/** One report in each state, newest first as the node lists them. The unit test reads the same file. */
const reported = readFileSync(new URL('./training/reports.jsonl', import.meta.url), 'utf8').trim().split('\n').map(line => JSON.parse(line)).reverse();
/** The page confirms these like a payment. */
export const TRAINING = ['work/training-control', 'work/source-add', 'work/source-decide'];

const refuse = (code, message) => { throw { code, message, hint: '' }; };

/** `loop` can be set from a flow to show another state of the training program. */
export function training(scene) {
  const { status, history, sources } = JSON.parse(kept);
  const empty = scene === 'empty';
  const self = {
    status, history: empty ? [] : history, sources: empty ? [] : sources, reports: empty ? [] : structuredClone(reported), silent: 0,
    pages: { 'work/training-history': () => self.history, 'work/training-reports': () => self.reports, 'work/data-sources': () => self.sources },
    single: {
      'work/training-status': () => ({ control: self.status.control, models: self.status.models, ...self.aim, loop: empty || !self.status.loop ? null : { ...self.status.loop, written: String(Date.now() - 20000 - self.silent * 60000) } }),
      'work/training-control': ({ run, max_memory = null, steering }) => { self.status.control = { run, max_memory, steering }; return { accepted: true }; },
      'work/source-add': input => {
        if (!input.url.startsWith('https://')) refuse('invalid-argument', 'The request is invalid.');
        const id = input.name.toLowerCase().replaceAll(/[^a-z0-9]+/g, '-');
        self.sources.push({ size: null, note: '', ...input, id, digest: createHash('sha256').update(id).digest('hex'), origin: 'added-by-human', status: 'pending', decided_at: null });
        return { accepted: true };
      },
      'work/source-decide': ({ id, digest, approve }) => {
        const row = self.sources.find(item => item.id === id) ?? refuse('not-found', 'The requested item was not found.');
        if (row.digest !== digest) refuse('stale-reference', 'The reference is stale.');
        Object.assign(row, { status: approve ? 'approved' : 'rejected', decided_at: String(Date.now()), digest: createHash('sha256').update(`${digest}${approve}`).digest('hex') });
        return { accepted: true };
      },
    },
  };
  return self;
}
