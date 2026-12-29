// Light or dark. The page follows the computer until a person chooses here.
// The choice is kept for this browser tab, like everything else on this page.

const KEY = 'nacre-theme';

export const theme = () => sessionStorage.getItem(KEY) ?? 'auto';

export function setTheme(name) {
  if (name === 'auto') sessionStorage.removeItem(KEY);
  else sessionStorage.setItem(KEY, name);
  showTheme();
}

export function showTheme() {
  const name = theme();
  if (name === 'auto') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = name;
}
