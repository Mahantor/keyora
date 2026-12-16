/* Holds the popup's first paint until the window is actually composed.
 *
 * Without this the popup painted in three visible stages:
 *   1. header + search + the TOTP list (Vue's first render)
 *   2. the passkey tab bar, injected by dist/passkey-list.js once #codes
 *      existed — it sits ABOVE the search box, so everything below it was
 *      shoved down by the height of the bar
 *   3. the webfont finishing, which re-flowed every string on screen
 *
 * The gate is purely additive: this script is what adds .pk-boot, so if it
 * never runs nothing is hidden. The CSS half lives in popup.css.
 *
 * Release conditions (every one of them bounded, so a stuck resource can never
 * leave a blank popup — the hard cap at the bottom is the final backstop):
 *   - window `load` has fired (Vue tree + scripts done)
 *   - __authpkList.isReady() (tab bar mounted, badge already showing the real
 *     count, first row render finished)
 *   - document.fonts.ready (no swap re-flow after the user is looking)
 *   - one paint (two animation frames)
 */
(function () {
  'use strict';

  var doc = document.documentElement;
  var CAP = 800;        /* ms — absolute upper bound on hiding        */
  var LIST_MS = 400;    /* how long to wait for the tab bar           */
  var FONT_MS = 350;    /* how long to wait for the webfont           */
  var PAINT_MS = 60;    /* how long to wait for a frame to be drawn   */
  var done = false;

  /* Added by us, so a script failure means "nothing hidden", not "blank". */
  doc.className = (doc.className ? doc.className + ' ' : '') + 'pk-boot';

  function reveal() {
    if (done) return;
    done = true;
    doc.className = doc.className.replace(/\bpk-boot\b/, '').replace(/\s+/g, ' ').trim() + ' pk-ready';
  }

  /* Every wait races a timer against its real condition. requestAnimationFrame
   * and font loading can both be throttled or deferred (background window,
   * hidden document), and a promise that never settles would leave the popup
   * invisible until the cap — which is exactly the stall this replaced. */
  function race(condition, ms) {
    return new Promise(function (resolve) {
      var settled = false;
      function fin() { if (settled) return; settled = true; resolve(); }
      condition(fin);
      setTimeout(fin, ms);
    });
  }

  function waitList() {
    return race(function (fin) {
      (function step() {
        var l = window.__authpkList;
        if (!l || typeof l.isReady !== 'function' || l.isReady()) return fin();
        setTimeout(step, 4);
      })();
    }, LIST_MS);
  }

  function waitFonts() {
    return race(function (fin) {
      if (document.fonts && document.fonts.ready) document.fonts.ready.then(fin, fin);
      else fin();
    }, FONT_MS);
  }

  function waitPaint() {
    return race(function (fin) {
      if (!window.requestAnimationFrame) return fin();
      requestAnimationFrame(function () { requestAnimationFrame(fin); });
    }, PAINT_MS);
  }

  function start() {
    waitList().then(waitFonts).then(waitPaint).then(reveal, reveal);
  }

  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);

  setTimeout(reveal, CAP);
})();
