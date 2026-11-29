function closeHints(except = null) {
  for (const hint of document.querySelectorAll('details.hint[open]')) {
    if (hint !== except) hint.open = false;
  }
}

document.addEventListener('click', (event) => {
  closeHints(event.target?.closest?.('details.hint'));
});

document.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape' || event.defaultPrevented) return;
  const focusedHint = document.activeElement?.closest('details.hint[open]');
  closeHints();
  focusedHint?.querySelector('summary')?.focus();
});
