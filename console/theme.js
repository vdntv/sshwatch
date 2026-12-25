const doc = document.documentElement;
try {
  doc.dataset.theme =
    localStorage.getItem("sshwatch-theme") ||
    (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
} catch {
  doc.dataset.theme = "light";
}

function bindTheme(button, onChange) {
  const glyphs = {
    moon: '<path d="M20.4 14.6A9 9 0 019.4 3.6a9 9 0 1011 11z"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 1v4m0 14v4M1 12h4m14 0h4M4 4l3 3m10 10 3 3M4 20l3-3M17 7l3-3"/>',
  };

  function update() {
    const dark = doc.dataset.theme === "dark";
    button.innerHTML =
      '<svg viewBox="0 0 24 24" aria-hidden="true">' +
      (dark ? glyphs.sun : glyphs.moon) +
      "</svg>";
    button.title = dark ? "Light mode" : "Dark mode";
    button.setAttribute("aria-label", button.title);
  }

  button.onclick = () => {
    doc.dataset.theme = doc.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem("sshwatch-theme", doc.dataset.theme);
    } catch {}
    update();
    onChange?.();
  };
  update();
}
