// Cloudflare Web Analytics: cookie-free page-view counts (no personal data, no consent banner needed).
// Loaded once; the beacon follows Material's instant navigation (history changes) on its own.
(function () {
  if (document.querySelector('script[src*="static.cloudflareinsights.com"]')) return;
  var s = document.createElement('script');
  s.defer = true;
  s.src = 'https://static.cloudflareinsights.com/beacon.min.js';
  s.setAttribute('data-cf-beacon', '{"token": "45cf82dafbb643ccaa9b396b6c309d23"}');
  document.head.appendChild(s);
})();
