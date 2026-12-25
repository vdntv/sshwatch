"use strict";

bindTheme(document.getElementById("theme"));

const viewer = document.getElementById("viewer");
const preview = viewer.querySelector("img");

for (const link of document.querySelectorAll(".capture a")) {
  link.addEventListener("click", (event) => {
    if (!viewer.showModal || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)
      return;
    event.preventDefault();
    const image = link.querySelector("img");
    preview.alt = image.alt;
    preview.width = image.getAttribute("width");
    preview.height = image.getAttribute("height");
    preview.src = link.href;
    document.getElementById("original").href = link.href;
    document.getElementById("figure-title").textContent =
      link.nextElementSibling.firstElementChild.textContent;
    viewer.showModal();
    viewer.scrollTop = 0;
    preview.parentElement.scrollTo(0, 0);
  });
}

document.getElementById("dismiss").onclick = () => viewer.close();
viewer.onclick = (event) => {
  if (event.target === viewer) viewer.close();
};
