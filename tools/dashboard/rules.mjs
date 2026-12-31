// What a picture and a flow check on the screen they are on.

/**
 * What no screen may show: a command, a file a person would have to edit, a
 * tooltip on a control, or a paragraph that explains. The one command of a
 * request stands in its numbered steps and nowhere else. Text in a warning or in
 * an empty state is short, and it is the only text that is a sentence.
 */
export const RULES = `(() => {
  const found = [];
  const seen = node => node.getClientRects().length > 0;
  const steps = [...document.querySelectorAll('.steps')].filter(seen);
  const text = steps.reduce((rest, part) => rest.replace(part.innerText, ''), document.body.innerText);
  const commands = steps.flatMap(part => [...part.querySelectorAll('.copybox code')].map(node => node.textContent));
  if (commands.length > 1) found.push('shows more than one command');
  for (const command of commands) if (!/^nacre wallet (training-access|(approve|join)-request --id [0-9a-f]{64})$/.test(command)) found.push('shows another command: ' + command);
  for (const pattern of [/\\bnacre [a-z]+[ -][a-z-]+/, /(^|\\s)--[a-z]/, /\\.nacre\\b/, /\\b[a-z-]+\\.json\\b/, /\\bterminal\\b/i, /\\b(CLI|stdin|grant of)\\b/]) {
    const at = pattern.exec(text);
    if (at) found.push('shows "' + text.slice(Math.max(0, at.index - 20), at.index + 50).replace(/\\s+/g, ' ') + '"');
  }
  for (const node of document.querySelectorAll('[title]')) found.push('has a tooltip on ' + node.tagName + ' ' + node.textContent.slice(0, 30));
  for (const node of [...document.querySelectorAll('main p, main small, dialog[open] p, dialog[open] small')].filter(seen)) {
    const words = node.textContent.trim().split(/\\s+/).length;
    const most = node.closest('.notice, .state') ? 24 : 12;
    if (words > most) found.push('explains in ' + words + ' words: ' + node.textContent.slice(0, 70));
  }
  return found;
})()`;
