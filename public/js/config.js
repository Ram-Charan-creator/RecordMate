// Centralized API & Firebase configuration for RecordMate frontend (Vercel static hosting).
// All frontend fetch() calls read window.API_BASE_URL with credentials: 'include'.
(function () {
  if (!window.API_BASE_URL) {
    var host = window.location.hostname;
    if (host === 'localhost' || host === '127.0.0.1') {
      window.API_BASE_URL = 'http://localhost:8787';
    } else {
      window.API_BASE_URL = 'https://recordmate-api.adituitionofficial2.workers.dev';
    }
  }
  window.VAPID_PUBLIC_KEY =
    'BE8IL26TDmIwf3wZvaTvqNHh7aJ01_pAChh2ZcwdnjlULh88Ve65f4QNqi-zRobNuBBcKzaQe7TiszNKv_s_g6Q';
  window.FIREBASE_CONFIG = {
    apiKey: 'AIzaSyDmOJJX6Yl4gqTjoS5Yh22i3QouNgFuCwU',
    authDomain: 'proofly-ee1bd.firebaseapp.com',
    projectId: 'proofly-ee1bd',
    storageBucket: 'proofly-ee1bd.firebasestorage.app',
    messagingSenderId: '309094432415',
    appId: '1:309094432415:web:d81735ca41b758f7a72caa',
    measurementId: 'G-QD1VX4EPEY',
  };
})();
