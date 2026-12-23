const doc = document.documentElement;
try {
  doc.dataset.theme =
    localStorage.getItem("sshwatch-theme") ||
    (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
} catch {
  doc.dataset.theme = "light";
}
