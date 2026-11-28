# Audit UI/UX — AD Web (Rust)

Périmètre : `crates/ad-web/src/html.rs` et `crates/ad-web/static/app.css` uniquement (lecture seule, aucun rendu réel).
Les ratios de contraste sont estimés à la main, à vérifier avec un outil. Maquette de la refonte : `docs/design-mockup.html`.

Priorités : **P1** bloquant ou risque d'erreur · **P2** gêne importante · **P3** finition.

---

## P1 — Accessibilité et sécurité d'usage

### 1. Aucun style `:focus-visible` ; pas de lien d'évitement
- `app.css:1-23` (aucune règle `:focus`) ; `html.rs:13` (pas de skip link), `html.rs:21` (`<main>` sans `id`).
- **Impact** : au clavier, le focus dépend du style navigateur. Il est peu visible sur le bandeau `#10233f` et sur les boutons bleus. Il faut passer par 16 liens de nav avant chaque contenu.
- **Correction** :
```css
:focus-visible{outline:3px solid #f5a623;outline-offset:2px;border-radius:3px}
.skip{position:absolute;left:-999px}.skip:focus{left:8px;top:8px;background:#fff;color:#000;padding:8px;z-index:9}
```
```html
<a class="skip" href="#main">Aller au contenu</a> … <main id="main" tabindex="-1">
```

### 2. Actions destructrices sans confirmation ni distinction suffisante
- `html.rs:68-75` (Désactiver, Appliquer le départ), `html.rs:173` (Déverrouiller), `html.rs:192` (Restaurer).
- **Impact** : un clic suffit à désactiver un compte ou à lancer un départ en plusieurs étapes. Dans les tableaux, tous les boutons s'appellent « Déverrouiller » ou « Restaurer » et un lecteur d'écran ne sait pas pour quel objet.
- **Correction** : étape de confirmation côté serveur, ou `<dialog>` sans JS, plus un libellé contextuel :
```html
<button aria-label="Déverrouiller {nom}">Déverrouiller</button>
<button class="danger" formaction="/users/disable/confirm">Désactiver…</button>
```
Séparer visuellement la « zone dangereuse » : `.card.danger-zone{border-color:var(--danger)}`.

### 3. Contraste du texte secondaire (`--muted`) et liens non stylés
- `app.css:1` (`--muted:#677386` sur `--bg:#f5f6f8`), `app.css:16` (th 13px en muted), `app.css:22` (footer).
- **Impact** : le ratio estimé est d'environ 4,3 à 4,6:1, à la limite de AA (4,5) pour du texte de 13 px. Les `<a>` du `<main>` n'ont aucune règle : ils prennent le bleu/violet « visited » du navigateur, incohérent avec `--accent`.
- **Correction** :
```css
:root{--muted:#4f5b6d}
main a{color:var(--accent);text-underline-offset:2px}main a:visited{color:#5b3fb0}
```

### 4. Information portée par du texte brut ou la couleur seule
- `html.rs:57`, `html.rs:99` (« actif » / « désactivé » en texte nu), `html.rs:183` (LAPS « présent/absent »), `html.rs:104` et `html.rs:140` (`{:?}` du `enum` : valeurs anglaises brutes `User`, `critical`).
- **Impact** : l'état d'un compte ne se repère pas en un coup d'œil dans une longue liste. La sévérité est affichée en anglais dans une interface en français.
- **Correction** : badges avec icône textuelle (pas la couleur seule) et table de traduction côté Rust :
```html
<span class="badge ok">● Actif</span> <span class="badge off">○ Désactivé</span>
```
```css
.badge{padding:2px 8px;border-radius:20px;font-size:12px;font-weight:600}
.badge.ok{background:#dcfae6;color:#085d3a}.badge.off{background:#f2f4f7;color:#344054}
```

### 5. Alertes et messages non annoncés
- `html.rs:26` (`.alert` sans rôle), `html.rs:155` (`message_page`).
- **Impact** : une erreur de connexion n'est pas annoncée aux lecteurs d'écran.
- **Correction** : `<div class="alert" role="alert">` pour les erreurs ; `role="status"` pour les succès.

### 6. HTML non échappé injecté dans `m365_page` (à vérifier côté appelant)
- `html.rs:146` : `licenses` et `mailboxes` sont insérés sans `e()`, contrairement au reste du module (voir l'en-tête, `html.rs:1`).
- **Impact** : si ces chaînes contiennent des données annuaire, il y a un risque XSS. C'est hors périmètre UI mais critique.
- **Correction** : échapper, ou typer ces paramètres comme fragments HTML de confiance.

---

## P2 — Navigation, tableaux, responsive

### 7. Navigation : 16 liens à plat, sans état actif, sans landmark nommé
- `html.rs:14-19`, `app.css:6`.
- **Impact** : pas de repère de page courante. Aucun regroupement : annuaire, sécurité et administration sont mélangés. Sur mobile la barre occupe 4 à 6 lignes avant le contenu (`app.css:23` ne réduit que l'espace). Les cibles tactiles font environ 21 px de haut.
- **Correction** :
```html
<nav aria-label="Principal"><a href="/users" aria-current="page">Utilisateurs</a>…
```
```css
nav a{padding:10px 8px;border-radius:6px}nav a[aria-current=page]{background:#29456f;font-weight:600}
```
Regrouper en 3 blocs (Annuaire / Sécurité / Administration), en barre latérale à partir de 900 px et en `<details>` repliable en dessous (voir la maquette).

### 8. Layout complet (nav + « Déconnexion ») affiché sur la page de connexion
- `html.rs:37` appelle `layout()` ; `html.rs:13-20`.
- **Impact** : un visiteur non authentifié voit 16 liens qui mènent à une redirection, et un bouton de déconnexion. C'est déroutant.
- **Correction** : variante `layout_public()` sans `<nav>` ni formulaire de logout, avec une carte centrée (`max-width:420px`).

### 9. Tableaux : `display:block` casse la sémantique ; pas de légende ni de `scope`
- `app.css:23` (`table{display:block;overflow-x:auto}`), `html.rs:60`, `html.rs:94`, `html.rs:100`, `html.rs:161`, `html.rs:167`.
- **Impact** : en mobile, le tableau perd son rôle `table` pour certains lecteurs d'écran. Les colonnes `DN` et `GUID` (`html.rs:161`, `html.rs:167`) forcent un défilement horizontal sur des cellules très longues. Les `<th>` n'ont pas de `scope`. Les nombres (`html.rs:93` membres) sont alignés à gauche.
- **Correction** : un conteneur au lieu de `display:block` :
```html
<div class="table-wrap" tabindex="0" role="region" aria-label="Liste des utilisateurs"><table>
<caption class="sr">Utilisateurs du domaine {domain}</caption><thead><tr><th scope="col">Nom</th>…
```
```css
.table-wrap{overflow-x:auto}.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}
td.dn{max-width:28ch;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
```
En mobile, option « carte » : `td::before{content:attr(data-label)}` avec `data-label` dans `html.rs`.

### 10. Lisibilité des listes : pas de tri, pagination, zébrage, en-tête collant
- `app.css:15-16`, `html.rs:53-63`.
- **Impact** : le survol `#f8fafc` sur `#fff` est quasi invisible. Une liste d'utilisateurs longue n'a ni en-tête collant ni compteur de résultats. Les groupes (`html.rs:57`) sont une chaîne séparée par des virgules qui s'étire sur plusieurs lignes.
- **Correction** :
```css
thead th{position:sticky;top:0;background:var(--card)}
tbody tr:nth-child(even) td{background:#fafbfc}tr:hover td{background:#eef3fb}
td.groups{max-width:30ch;color:var(--muted);font-size:13px}
```
Ajouter « 42 résultats » au-dessus de la table et une pagination serveur (`?page=`).

### 11. États vides placés après un tableau vide, ou absents
- Après la table : `html.rs:106`, `html.rs:177`, `html.rs:196`, `html.rs:202`. Absents : `html.rs:60` (utilisateurs), `html.rs:94` (groupes), `html.rs:100` (ordinateurs), `html.rs:161` (OU), `html.rs:167` (GPO), `html.rs:186` (LAPS), `html.rs:41` (journal du tableau de bord).
- **Impact** : l'utilisateur voit une en-tête de table seule, puis un message discret en dessous. Sans message, on se demande si la page est cassée. Le message n'indique pas quoi faire ensuite.
- **Correction** : rendre le message **à la place** de la table, avec une action :
```html
<div class="empty"><p><strong>Aucun utilisateur ne correspond à « {filter} ».</strong></p>
<p class="muted">Vérifiez l'orthographe ou <a href="/users">effacez le filtre</a>.</p></div>
```
```css
.empty{text-align:center;padding:32px 16px;border:1px dashed var(--border);border-radius:10px}
```

### 12. Cibles tactiles et zoom iOS
- `app.css:14` (`.inline button{padding:4px 10px;font-size:13px}` ≈ 26 px de haut), `app.css:11`, `app.css:17` (inputs en 15 px).
- **Impact** : cibles inférieures à 24-44 px, difficiles à toucher. Les champs à 15 px déclenchent un zoom automatique sur iOS.
- **Correction** : `button,input,select{min-height:40px}` ; `input,select{font-size:16px}` ; `.inline button{padding:8px 12px}`.

### 13. Formulaires : états et aide manquants
- `app.css:11-13` ; `html.rs:29-35`, `html.rs:119-125`.
- **Impact** : pas d'état `:disabled`/`:hover`/`:active` sur les boutons. Pas de `autocomplete` sur Serveur/Port. Pas de texte d'aide ni de `aria-describedby` (par exemple « LDAPS » vs « StartTLS » : les deux sont-ils exclusifs ?). Le formulaire de filtre `html.rs:59` n'a pas de `aria-label` (seule la recherche `html.rs:47` en a un). Les champs affichent le focus du navigateur uniquement.
- **Correction** :
```css
button:hover{filter:brightness(1.1)}button:disabled{opacity:.5;cursor:not-allowed}
input:focus-visible{border-color:var(--accent);box-shadow:0 0 0 3px #1558d633}
```

---

## P2 — Tableau de bord

### 14. Hiérarchie plate : les chiffres clés sont noyés dans une phrase
- `html.rs:44-46`, `app.css:10`.
- **Impact** : « 120 utilisateurs · 14 groupes · 80 ordinateurs » se lit comme du texte. Le score `NN/100` est toujours bleu, qu'il soit bon ou mauvais. Le journal affiche `event` brut en `<code>` sans date.
- **Correction** : une tuile par chiffre, cliquable, et un score à code couleur avec libellé :
```html
<a class="kpi" href="/users"><span class="kpi-n">120</span><span class="kpi-l">Utilisateurs</span></a>
<p class="score warn">62<small>/100</small> <span class="badge">À améliorer</span></p>
```
```css
.kpi{display:block;text-decoration:none;color:inherit}.kpi-n{font-size:32px;font-weight:700;display:block}
.score.ok{color:#067647}.score.warn{color:#b54708}.score.bad{color:#b42318}
```
Mettre la recherche (`html.rs:47`) avant les cartes, car c'est l'action la plus fréquente.

---

## P3 — Cohérence visuelle et dark mode

### 15. Pas de dark mode ; couleurs codées en dur
- `app.css:1` (variables partielles), mais `#10233f`, `#f8fafc`, `#e8f0fe`, `#f2f4f7`, `#fff1f0` sont en dur (`app.css:3,6,16,18,19,20,21`). Aucun `color-scheme`, aucun `prefers-color-scheme`.
- **Impact** : fort éblouissement en salle serveur ; les contrôles natifs (cases, scrollbars) restent clairs.
- **Correction** : étendre les variables (surface, texte, badges) et :
```css
:root{color-scheme:light dark}
@media(prefers-color-scheme:dark){:root{--bg:#0e1621;--card:#16202e;--fg:#e6ebf2;--muted:#9aa7ba;--border:#2a3748;--accent:#6ea2ff}}
```
Attention : `custom_css()` (`html.rs:229`) permet une personnalisation ; les variables doivent rester surchargeables.

### 16. Incohérences de ton et de typographie
- `html.rs:202-203` : « enumerable », « exposes » sans accents ; `html.rs:77` vs `html.rs:196` : tournures différentes pour l'état vide ; `html.rs:84` « inactif » vs `html.rs:57` « désactivé » pour la même notion ; `html.rs:155` lien « Retour » qui renvoie toujours au tableau de bord.
- **Correction** : un glossaire unique (« Actif / Désactivé »), accents corrigés, et lien de retour contextuel (« ← Retour aux utilisateurs »).

### 17. Fiche utilisateur : paragraphes au lieu d'une liste de définitions
- `html.rs:79-87`.
- **Impact** : 6 informations alignées en phrases ; on ne peut ni les scanner ni les comparer.
- **Correction** :
```html
<dl class="props"><dt>Email</dt><dd>…</dd><dt>État</dt><dd><span class="badge ok">● Actif</span></dd>…</dl>
```
```css
.props{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px}.props dt{color:var(--muted)}.props dd{margin:0}
```

### 18. Divers
- `html.rs:150` : le journal d'audit affiche du JSON brut ; préférer un tableau Date / Événement / Détail.
- `html.rs:207-212` : les liens d'export ne précisent pas le format ni l'ouverture dans le navigateur ; ajouter « (JSON) » et `download`.
- `html.rs:12` : ajouter `<meta name="color-scheme" content="light dark">` et un `<meta name="theme-color">`.
- `app.css:8` : l'ombre `#0001` est invisible en dark ; la remplacer par une bordure.

---

## Ordre de mise en œuvre suggéré
1. P1 en un seul passage CSS (focus, contraste, badges) : peu de risque, gain immédiat.
2. Wrapper de tableau + états vides + `scope`/`caption` (modifs `html.rs` mécaniques).
3. Navigation groupée et variante publique pour le login.
4. Dark mode via variables.
