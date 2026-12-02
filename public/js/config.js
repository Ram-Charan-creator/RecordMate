// Centralized API configuration for RecordMate frontend (Vercel static hosting).
// All frontend fetch() calls read window.API_BASE_URL with credentials: 'include'.
(function () {
  if (window.API_BASE_URL) return;
  var host = window.location.hostname;
  if (host === 'localhost' || host === '127.0.0.1') {
    window.API_BASE_URL = 'http://localhost:8787';
  } else {
    window.API_BASE_URL = 'https://recordmate-api.adituitionofficial2.workers.dev';
  }
})();
