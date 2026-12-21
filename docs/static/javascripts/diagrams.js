// Draw each ```mermaid block as a diagram, with the copy of Mermaid this site serves.
// Without JavaScript, the diagram's text stays visible, and every diagram is followed by the
// same information as a list.
(function () {
  "use strict";
  // Zola marks a fenced block's language with data-lang.
  var blocks = document.querySelectorAll('pre > code[data-lang="mermaid"]');
  if (!blocks.length || !window.mermaid) {
    return;
  }
  blocks.forEach(function (code) {
    var diagram = document.createElement("div");
    diagram.className = "mermaid";
    diagram.textContent = code.textContent;
    code.parentElement.replaceWith(diagram);
  });
  var dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  window.mermaid.initialize({
    startOnLoad: false,
    securityLevel: "strict",
    // Number the diagrams 0, 1, 2… Mermaid otherwise names each one after the current
    // millisecond, so two diagrams drawn in the same millisecond share a name, and the second
    // is drawn inside the first.
    deterministicIds: true,
    // Keep sequence diagrams' text full size: long messages wrap onto more lines, and a diagram
    // still too wide scrolls sideways rather than shrinking until it cannot be read.
    sequence: { useMaxWidth: false, wrap: true, width: 140, actorMargin: 16 },
    // Less space between a flowchart's steps, so a long one needs less scrolling.
    flowchart: { rankSpacing: 30 },
    theme: dark ? "dark" : "default",
  });
  window.mermaid.run({ querySelector: ".mermaid" });
})();
