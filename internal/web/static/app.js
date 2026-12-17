// Kopieren-Knopf und Sicherheitsabfragen (CSP erlaubt kein Inline-JavaScript).
document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-copy]");
  if (!btn) return;
  const el = document.getElementById(btn.dataset.copy);
  try {
    await navigator.clipboard.writeText(el.textContent.trim());
    btn.textContent = "Kopiert ✓";
  } catch {
    const range = document.createRange();
    range.selectNodeContents(el);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
    btn.textContent = "Markiert – mit ⌘C kopieren";
  }
});

document.addEventListener("submit", (e) => {
  const form = e.target;
  if (form.dataset.confirm && !confirm(form.dataset.confirm)) {
    e.preventDefault();
    return;
  }
  if (form.hasAttribute("data-reason")) {
    const reason = prompt("Grund (optional, erscheint im Protokoll):", "");
    if (reason === null) {
      e.preventDefault();
      return;
    }
    form.querySelector('input[name="reason"]').value = reason;
  }
});
