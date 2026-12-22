(function () {
  try {
    var saved = localStorage.getItem('vs-theme');
    var root = document.documentElement;
    if (saved === 'light' || saved === 'dark') {
      root.dataset.theme = saved;
    } else {
      delete root.dataset.theme;
    }
  } catch (e) {
    // localStorage may be disabled in strict privacy contexts
  }
})();
