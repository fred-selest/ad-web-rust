// Formulaire « Créer un compte » : nom affiché et identifiant proposés à partir du prénom et du nom,
// selon la règle de nommage du domaine (attributs data-* du formulaire). Mêmes règles que
// ad_core::naming côté serveur. Un champ modifié à la main n'est plus réécrit.
(function () {
  "use strict";
  var MAP = { "œ": "oe", "æ": "ae", "ß": "ss", "ø": "o" };
  function asciiPart(s) {
    var out = "";
    s = s.trim().toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    for (var i = 0; i < s.length; i++) {
      var c = s[i];
      if (MAP[c]) { out += MAP[c]; }
      else if (/[a-z0-9]/.test(c)) { out += c; }
      else if (c === "-" && out !== "" && out[out.length - 1] !== "-") { out += "-"; }
    }
    return out.replace(/-+$/, "");
  }
  function join(a, sep, b) { return a && b ? a + sep + b : a + b; }
  function login(p, given, surname) {
    var g = asciiPart(given), s = asciiPart(surname), i = g.slice(0, 1), raw;
    switch (p) {
      case "initial_dot_surname": raw = join(i, ".", s); break;
      case "first_dot_surname": raw = join(g, ".", s); break;
      case "first_surname": raw = join(g, "", s); break;
      case "surname_initial": raw = join(s, "", i); break;
      case "surname_dot_first": raw = join(s, ".", g); break;
      default: raw = join(i, "", s);
    }
    return Array.from(raw).slice(0, 20).join("").replace(/[.-]+$/, "");
  }
  function words(s) { return s.trim().split(/\s+/).filter(Boolean).join(" "); }
  function display(p, given, surname) {
    var g = words(given), s = words(surname), up = s.toUpperCase(), pair;
    switch (p) {
      case "first_upper_surname": pair = [g, up]; break;
      case "upper_surname_first": pair = [up, g]; break;
      case "surname_first": pair = [s, g]; break;
      default: pair = [g, s];
    }
    return (pair[0] + " " + pair[1]).trim();
  }
  function setup(form) {
    var f = function (n) { return form.querySelector("[name=" + n + "]"); };
    var given = f("given_name"), surname = f("surname"), disp = f("display_name"), sam = f("sam"), suffix = f("upn_suffix");
    var preview = form.querySelector("[data-upn-preview]");
    if (!given || !surname) { return; }
    [disp, sam].forEach(function (el) {
      if (el) { el.addEventListener("input", function () { el.dataset.touched = el.value === "" ? "" : "1"; }); }
    });
    function refresh() {
      if (disp && !disp.dataset.touched) { disp.value = display(form.dataset.display, given.value, surname.value); }
      if (sam && !sam.dataset.touched) { sam.value = login(form.dataset.login, given.value, surname.value); }
      if (preview && sam) {
        var dom = suffix ? suffix.value : form.dataset.domain;
        preview.textContent = sam.value ? "Connexion : " + sam.value + "@" + dom : "";
      }
    }
    given.addEventListener("input", refresh);
    surname.addEventListener("input", refresh);
    if (sam) { sam.addEventListener("input", refresh); }
    if (suffix) { suffix.addEventListener("change", refresh); }
    refresh();
  }
  // Générateur de mot de passe (navigateur, CSPRNG) : rien n'est envoyé avant la soumission.
  function randIndex(n) {
    var lim = Math.floor(4294967296 / n) * n, b = new Uint32Array(1);
    do { crypto.getRandomValues(b); } while (b[0] >= lim);
    return b[0] % n;
  }
  function genPassword(len) {
    var sets = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!@#$%^&*-_=+?"];
    var all = sets.join(""), out = sets.map(function (s) { return s.charAt(randIndex(s.length)); });
    while (out.length < len) { out.push(all.charAt(randIndex(all.length))); }
    for (var i = out.length - 1; i > 0; i--) { var j = randIndex(i + 1), t = out[i]; out[i] = out[j]; out[j] = t; }
    return out.join("");
  }
  function pwdTools(form) {
    var pw = form.querySelector('input[name="password"]');
    if (!pw || !window.crypto || !crypto.getRandomValues) { return; }
    var bar = document.createElement("div");
    bar.className = "pwd-tools";
    function btn(label, fn) {
      var b = document.createElement("button");
      b.type = "button"; b.textContent = label; b.className = "btn-sm";
      b.addEventListener("click", fn); bar.appendChild(b); return b;
    }
    btn("Générer", function () { pw.value = genPassword(16); pw.type = "text"; pw.focus(); pw.select(); });
    btn("Afficher / masquer", function () { pw.type = pw.type === "password" ? "text" : "password"; });
    var cp = btn("Copier", function () {
      if (!pw.value) { return; }
      var done = function () { cp.textContent = "Copié"; setTimeout(function () { cp.textContent = "Copier"; }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(pw.value).then(done); }
      else { pw.select(); try { document.execCommand("copy"); done(); } catch (e) {} }
    });
    pw.parentNode.parentNode.insertBefore(bar, pw.parentNode.nextSibling);
  }
  document.querySelectorAll("form[data-naming]").forEach(setup);
  document.querySelectorAll("form[data-naming]").forEach(pwdTools);
})();
