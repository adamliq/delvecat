// The Licoryx Delvecat page. Splunk's page templates load pages/<view>.js as a classic script;
// the app itself is an ES module (build/delvecat.js), so this imports it with its styles.
// Both are this app's own files, next to this one (a relative import in a script loaded
// from a URL is relative to that script).
(function () {
  var self = document.currentScript && document.currentScript.src;
  var css = document.createElement("link");
  css.rel = "stylesheet";
  css.href = self ? new URL("../build/delvecat.css", self).href : "../build/delvecat.css";
  document.head.appendChild(css);
  import("../build/delvecat.js").catch(function (err) {
    document.body.textContent = "Licoryx Delvecat could not load: " + err;
  });
})();
