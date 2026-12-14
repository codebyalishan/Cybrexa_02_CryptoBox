/* =========================================================
   CryptoBox — script.js
   Three modules: Strength Analyzer, Password Generator,
   Breach Pattern Checker.
   No external libraries. No data leaves the browser.
   ========================================================= */

"use strict";

/* ---------------------------------------------------------
   BREACH DATABASE — 100 most common passwords
   Check is case-insensitive.
   --------------------------------------------------------- */
var BREACH_DB = [
  "123456","password","123456789","12345678","12345","1234567",
  "qwerty","abc123","111111","123123","admin","letmein","welcome",
  "monkey","dragon","master","sunshine","princess","iloveyou",
  "shadow","superman","michael","qwerty123","1q2w3e4r","passw0rd",
  "password1","password123","1234","12341234","000000","654321",
  "666666","888888","1111111","1234567890","123321","555555",
  "lovely","7777777","welcome1","baseball","football","soccer",
  "batman","access","mustang","jessica","charlie","donald",
  "hello","freedom","whatever","nicole","joshua","purple",
  "tigger","hunter","buster","thomas","robert","soccer1",
  "george","enter","passw0rd","lakers","cookie","jesus",
  "qazwsx","zxcvbnm","qwertyuiop","asdfghjkl","zxcvbn",
  "myspace1","test","test123","hello123","login","matrix",
  "trustno1","internet","dallas","maverick","123qwe",
  "monkey123","1q2w3e","pass","love","flower","pepper",
  "andrew","daniel","computer","batman","happy","lucky",
  "killer","magic","money","nothing","pass123","sex",
  "secret","fire","rock","guitar","cheese","coffee","diamond"
];

/* ---------------------------------------------------------
   MODULE 1 — STRENGTH ANALYZER
   --------------------------------------------------------- */

var pwInput   = document.getElementById("pw-input");
var pwToggle  = document.getElementById("pw-toggle");
var eyeOpen   = document.getElementById("eye-open");
var eyeClosed = document.getElementById("eye-closed");
var segs      = document.querySelectorAll("#strength-segs span");
var sLabel    = document.getElementById("strength-label");
var statEnt   = document.getElementById("stat-entropy");
var statTime  = document.getElementById("stat-time");
var statTUnit = document.getElementById("stat-time-unit");
var statPool  = document.getElementById("stat-pool");
var breachMini     = document.getElementById("breach-mini");
var breachMiniVal  = document.getElementById("breach-mini-val");
var criteriaItems  = document.querySelectorAll(".criteria li");

/* Visibility toggle */
pwToggle.addEventListener("click", function () {
  var isText = pwInput.type === "text";
  pwInput.type = isText ? "password" : "text";
  eyeOpen.style.display  = isText ? "block" : "none";
  eyeClosed.style.display = isText ? "none"  : "block";
});

/* Character pool size for entropy */
function poolSize(pw) {
  var has = { lower: false, upper: false, digit: false, symbol: false, space: false };
  for (var i = 0; i < pw.length; i++) {
    var c = pw[i];
    if (/[a-z]/.test(c))      has.lower  = true;
    else if (/[A-Z]/.test(c)) has.upper  = true;
    else if (/[0-9]/.test(c)) has.digit  = true;
    else if (c === " ")        has.space  = true;
    else                       has.symbol = true;
  }
  var pool = 0;
  if (has.lower)  pool += 26;
  if (has.upper)  pool += 26;
  if (has.digit)  pool += 10;
  if (has.symbol) pool += 32;
  if (has.space)  pool += 1;
  return pool || 26; // fallback
}

/* Shannon-style entropy: log2(pool^len) */
function entropy(pw) {
  if (!pw.length) return 0;
  var p = poolSize(pw);
  return Math.round(pw.length * Math.log2(p));
}

/* Time to crack (online attack: 10 guesses/s) */
function timeToCrack(bits) {
  var combinations = Math.pow(2, bits);
  var seconds = combinations / 10 / 2; // average = half keyspace
  if (seconds < 1)        return ["< 1 second", ""];
  if (seconds < 60)       return [Math.round(seconds).toString(), "seconds"];
  if (seconds < 3600)     return [Math.round(seconds/60).toString(), "minutes"];
  if (seconds < 86400)    return [Math.round(seconds/3600).toString(), "hours"];
  if (seconds < 2592000)  return [Math.round(seconds/86400).toString(), "days"];
  if (seconds < 31536000) return [Math.round(seconds/2592000).toString(), "months"];
  var years = seconds / 31536000;
  if (years < 1e6)   return [years.toExponential(1), "years"];
  if (years < 1e12)  return [">1M", "years"];
  return ["∞", ""];
}

/* Strength level 0-5 */
function strengthLevel(pw) {
  if (!pw.length) return 0;
  var ent = entropy(pw);
  var crit = criteriaCheck(pw);
  var passed = Object.values(crit).filter(Boolean).length;
  if (ent < 28 || passed < 2) return 1;
  if (ent < 40 || passed < 3) return 2;
  if (ent < 60 || passed < 4) return 3;
  if (ent < 80 || passed < 5) return 4;
  return 5;
}

var LEVEL_COLOR = ["", "#E2574C", "#E8813B", "#E8C339", "#88C057", "#49C5BB"];
var LEVEL_LABEL = ["", "VERY WEAK", "WEAK", "FAIR", "STRONG", "VERY STRONG"];

function criteriaCheck(pw) {
  return {
    length: pw.length >= 8,
    upper:  /[A-Z]/.test(pw),
    lower:  /[a-z]/.test(pw),
    digit:  /[0-9]/.test(pw),
    symbol: /[^a-zA-Z0-9]/.test(pw),
    long:   pw.length >= 14
  };
}

function renderAnalyzer(pw) {
  if (!pw.length) {
    segs.forEach(function(s) { s.style.background = ""; });
    sLabel.textContent = "—";
    sLabel.style.color = "";
    statEnt.textContent = "—";
    statTime.textContent = "—";
    statTUnit.textContent = "online · 10/s";
    statPool.textContent = "—";
    breachMiniVal.textContent = "—";
    breachMini.style.borderColor = "";
    criteriaItems.forEach(function(li) { li.classList.remove("pass"); });
    return;
  }

  var lvl   = strengthLevel(pw);
  var color = LEVEL_COLOR[lvl];
  var ent   = entropy(pw);
  var pool  = poolSize(pw);
  var tc    = timeToCrack(ent);
  var crit  = criteriaCheck(pw);

  // Segments
  segs.forEach(function(s, i) {
    s.style.background = i < lvl ? color : "";
  });
  sLabel.textContent = LEVEL_LABEL[lvl];
  sLabel.style.color = color;

  // Stats
  statEnt.textContent  = ent;
  statEnt.style.color  = color;
  statTime.textContent = tc[0];
  statTUnit.textContent = (tc[1] ? tc[1] + " · " : "") + "online · 10/s";
  statPool.textContent = pool;

  // Criteria
  criteriaItems.forEach(function(li) {
    var key = li.getAttribute("data-key");
    li.classList.toggle("pass", !!crit[key]);
  });

  // Breach mini
  var inBreach = BREACH_DB.indexOf(pw.toLowerCase()) !== -1;
  breachMiniVal.textContent = inBreach ? "⚠ WARN" : "✓ SAFE";
  breachMini.style.setProperty(
    "--stat-color", inBreach ? "var(--red)" : "var(--teal)"
  );
  breachMiniVal.style.color = inBreach ? "var(--red)" : "var(--teal)";
}

pwInput.addEventListener("input", function() {
  renderAnalyzer(pwInput.value);
});

/* ---------------------------------------------------------
   MODULE 2 — PASSWORD GENERATOR
   --------------------------------------------------------- */

var lenSlider  = document.getElementById("len-slider");
var lenVal     = document.getElementById("len-val");
var genBtn     = document.getElementById("gen-btn");
var genOutput  = document.getElementById("gen-output");
var copyBtn    = document.getElementById("copy-btn");
var copyIcon   = document.getElementById("copy-icon");
var checkIcon  = document.getElementById("check-icon");
var poolInfo   = document.getElementById("pool-info");
var optUpper   = document.getElementById("opt-upper");
var optLower   = document.getElementById("opt-lower");
var optDigit   = document.getElementById("opt-digit");
var optSymbol  = document.getElementById("opt-symbol");

var CHARS = {
  upper:  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lower:  "abcdefghijklmnopqrstuvwxyz",
  digit:  "0123456789",
  symbol: "!@#$%^&*()_+-=[]{}|;:,.<>?"
};

function buildCharPool() {
  var pool = "";
  if (optUpper.checked)  pool += CHARS.upper;
  if (optLower.checked)  pool += CHARS.lower;
  if (optDigit.checked)  pool += CHARS.digit;
  if (optSymbol.checked) pool += CHARS.symbol;
  return pool;
}

function updatePoolInfo() {
  var p = buildCharPool();
  poolInfo.textContent = "Pool: " + (p.length || "0") + " chars";
}

/* Cryptographically secure random integer in [0, max) */
function secureRand(max) {
  var arr = new Uint32Array(1);
  var limit = Math.floor(0xFFFFFFFF / max) * max;
  do { crypto.getRandomValues(arr); } while (arr[0] >= limit);
  return arr[0] % max;
}

function generatePassword() {
  var pool = buildCharPool();
  if (!pool.length) {
    genOutput.textContent = "Select at least one character set.";
    genOutput.style.color = "var(--red)";
    copyBtn.disabled = true;
    return;
  }
  var len = parseInt(lenSlider.value, 10);
  var pw = "";
  for (var i = 0; i < len; i++) {
    pw += pool[secureRand(pool.length)];
  }

  // Guarantee at least one char from each selected set
  var sets = [];
  if (optUpper.checked)  sets.push(CHARS.upper);
  if (optLower.checked)  sets.push(CHARS.lower);
  if (optDigit.checked)  sets.push(CHARS.digit);
  if (optSymbol.checked) sets.push(CHARS.symbol);

  if (sets.length > 1 && pw.length >= sets.length) {
    var arr = pw.split("");
    sets.forEach(function(set, i) {
      var pos = secureRand(arr.length);
      arr[pos] = set[secureRand(set.length)];
    });
    // Shuffle to avoid the guaranteed chars clustering at known positions
    for (var j = arr.length - 1; j > 0; j--) {
      var k = secureRand(j + 1);
      var tmp = arr[j]; arr[j] = arr[k]; arr[k] = tmp;
    }
    pw = arr.join("");
  }

  genOutput.textContent = pw;
  genOutput.style.color = "var(--teal)";
  copyBtn.disabled = false;
}

lenSlider.addEventListener("input", function() {
  lenVal.textContent = lenSlider.value;
  updatePoolInfo();
});

[optUpper, optLower, optDigit, optSymbol].forEach(function(el) {
  el.addEventListener("change", updatePoolInfo);
});

genBtn.addEventListener("click", generatePassword);

copyBtn.addEventListener("click", function() {
  var pw = genOutput.textContent;
  if (!pw || pw === "— click generate —") return;

  navigator.clipboard.writeText(pw).then(function() {
    copyIcon.style.display  = "none";
    checkIcon.style.display = "block";
    copyBtn.style.borderColor = "var(--teal)";
    copyBtn.style.color       = "var(--teal)";
    setTimeout(function() {
      copyIcon.style.display  = "block";
      checkIcon.style.display = "none";
      copyBtn.style.borderColor = "";
      copyBtn.style.color       = "";
    }, 1800);
  }).catch(function() {
    // Fallback for browsers that block clipboard without HTTPS
    genOutput.style.outline = "2px solid var(--amber)";
    genOutput.focus();
    setTimeout(function() { genOutput.style.outline = ""; }, 1500);
  });
});

// Initialize pool info on load
updatePoolInfo();

/* ---------------------------------------------------------
   MODULE 3 — BREACH CHECKER
   --------------------------------------------------------- */

var breachInput  = document.getElementById("breach-input");
var breachBtn    = document.getElementById("breach-btn");
var breachResult = document.getElementById("breach-result");
var brIcon       = document.getElementById("br-icon");
var brStatus     = document.getElementById("br-status");
var brDetail     = document.getElementById("br-detail");

function runBreachCheck() {
  var val = breachInput.value;
  if (!val.length) {
    breachResult.className = "breach-result";
    brIcon.textContent = "—";
    brStatus.textContent = "No input";
    brDetail.textContent = "Enter a password above and click Check.";
    return;
  }

  var found = BREACH_DB.indexOf(val.toLowerCase()) !== -1;

  if (found) {
    breachResult.className = "breach-result warn";
    brIcon.textContent = "⚠";
    brStatus.textContent = "WARN — Breach Pattern Detected";
    brDetail.textContent =
      "This password appears in the breach database of 100 commonly used " +
      "passwords. Attackers try these first. Do not use it.";
  } else {
    breachResult.className = "breach-result safe";
    brIcon.textContent = "✓";
    brStatus.textContent = "SAFE — Not in Breach Database";
    brDetail.textContent =
      "This password was not found in the 100 common-password breach list. " +
      "Combine this check with a high strength score for best security.";
  }
}

breachBtn.addEventListener("click", runBreachCheck);
breachInput.addEventListener("keydown", function(e) {
  if (e.key === "Enter") runBreachCheck();
});
