// Static-analysis fixture only. Do not call these functions or load in a page.
function htmlCandidate(node, value) {
  node.innerHTML = value;
}
function plainTextExample(node, value) {
  node.textContent = value;
}
