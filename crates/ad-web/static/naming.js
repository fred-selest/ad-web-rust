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
  document.querySelectorAll("form[data-naming]").forEach(setup);
})();
