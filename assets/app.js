// 深淺色、側邊欄、首頁進度
(function () {
  var root = document.documentElement;
  function save(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  function read(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }

  document.getElementById("themeBtn").onclick = function () {
    var dark = root.getAttribute("data-theme") === "dark" ||
      (!root.hasAttribute("data-theme") && matchMedia("(prefers-color-scheme:dark)").matches);
    var next = dark ? "light" : "dark";
    root.setAttribute("data-theme", next);
    save("lsk_theme", next);
  };
  var side = document.getElementById("sideBtn");
  side.setAttribute("aria-expanded", String(!root.classList.contains("side-collapsed")));
  side.onclick = function () {
    var closed = root.classList.toggle("side-collapsed");
    side.setAttribute("aria-expanded", String(!closed));
    save("lsk_sidebar", closed ? "collapsed" : "open");
  };

  document.querySelectorAll("[data-quiz]").forEach(function (card) {
    var done = 0, total = Number(card.dataset.total);
    try { done = JSON.parse(read("lsk_quiz_" + card.dataset.quiz) || "[]").length; } catch (e) {}
    var p = card.querySelector(".prog");
    p.textContent = done >= total ? "✓ 完成" : done ? "測驗 " + done + "/" + total : "";
    p.classList.toggle("full", done >= total);
  });

  // 側邊欄標出正在讀的段落
  var links = [].slice.call(document.querySelectorAll('.sidenav a[href^="#"]'));
  if (links.length && "IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        links.forEach(function (a) {
          var on = a.hash === "#" + e.target.id;
          a.classList.toggle("cur", on);
          if (on) a.setAttribute("aria-current", "location"); else a.removeAttribute("aria-current");
        });
      });
    }, { rootMargin: "-70px 0px -70% 0px" });
    links.forEach(function (a) { io.observe(document.querySelector(a.hash)); });
  }
})();
