/* ============================================================
   ScamRadar India — LANE 3: Checker logic
   "Paisa bhejne se pehle, check karo."

   IMPORTANT (sach, aur code me bhi wahi): ye checker 100%
   client-side heuristic hai. Koi network call NAHI hoti —
   user ka text browser se bahar kahin nahi jata.
   Ye risk signals batata hai, final faisla nahi.

   API:
     analyzeRisk(text) -> { score: 0-100,
                            band: "Kam Risk" | "Risky" | "Zyada Khatra",
                            reasons: [string...],
                            steps:   [string...] }
     EXAMPLES          -> { "digital-arrest": "...", ... }
     initChecker()     -> DOM wiring (leader app.js se call karega)
                          ids: checkerInput, checkerBtn, checkerResult
                          example buttons: [data-example="digital-arrest"]
   ============================================================ */
(function (global) {
  "use strict";

  /* ---------------- Examples (realistic message texts) ---------------- */
  var EXAMPLES = {
    "digital-arrest":
      "Main CBI officer bol raha hoon. Aapke Aadhaar par money laundering ka case darj hai aur digital arrest warrant nikal gaya hai. Video call par bane raho, kisi ko mat batao, warna police aakar turant arrest kar legi. Apna paisa safe account mein abhi transfer karo, 2 ghante mein aapka account freeze ho jayega.",
    "fake-trading":
      "Hamare Telegram trading group ko join karo! Daily sure shot tips aur guaranteed return — 30 din mein paisa double pakka. Profit withdraw karne ke liye pehle withdrawal tax bhejna hoga. Join karne ke liye link kholo: bit.ly/profit-group99 — last chance hai, seats khatm hone wali hain!",
    "normal-alert":
      "SBI Alert: Aapke account XX1234 se Rs 500.00 debit hue hain. Balance aur statement ke liye official website dekhein: https://sbi.co.in — Bank kabhi OTP ya PIN nahi maangta. Do not share your OTP/PIN with anyone."
  };

  /* Har example ka expected band (tests + UI hint ke liye) */
  var EXAMPLE_EXPECTED = {
    "digital-arrest": "Zyada Khatra",
    "fake-trading": "Zyada Khatra",
    "normal-alert": "Kam Risk"
  };

  /* ---------------- Official domains (safe signal) ---------------- */
  var OFFICIAL_DOMAINS = [
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "pnbindia.in", "bankofbaroda.in",
    "paytm.com", "phonepe.com", "google.com", "rbi.org.in",
    "gov.in", "nic.in", "cybercrime.gov.in", "uidai.gov.in",
    "incometax.gov.in", "npci.org.in"
  ];

  /* Brand naam jo fake domain me istemal hote hain */
  var BRAND_TOKENS = ["sbi", "hdfc", "icici", "axis", "kotak", "paytm",
    "gpay", "googlepay", "phonepe", "pnb", "rbi", "uidai", "aadhaar", "aadhar"];

  function extractDomains(text) {
    var found = [];
    var re = /\b(?:https?:\/\/)?(?:www\.)?([a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+)\b/gi;
    var m;
    while ((m = re.exec(text)) !== null) {
      var d = m[1].toLowerCase();
      /* sirf asli domain-jaisi cheez: TLD kam se kam 2 akshar, number-only nahi */
      var tld = d.split(".").pop();
      if (/^[a-z]{2,}$/.test(tld) && found.indexOf(d) === -1) found.push(d);
    }
    return found;
  }

  function isOfficial(domain) {
    return OFFICIAL_DOMAINS.some(function (off) {
      return domain === off || domain.endsWith("." + off);
    });
  }

  /* ---------------- Rules ----------------
     Har rule: id, weight, test(ctx) -> bool, reason (Roman Hindi/English),
     step (optional: us rule par khaas "ab kya karo").
     ctx = { raw, t (lowercase), domains }                        */
  var RULES = [
    {
      id: "digital-arrest",
      weight: 40,
      test: function (c) {
        if (/digital\s*arrest/.test(c.t)) return true;
        var authority = /\b(police|cbi|ed|enforcement directorate|customs|narcotics|crime branch|cyber cell|inspector|officer)\b/.test(c.t);
        var threat = /(arrest|warrant|money laundering|hawala|fir|jail|giraftar|parcel.*(drugs|illegal|customs)|case darj|legal action| court)/.test(c.t);
        return authority && threat;
      },
      reason: "Police / CBI / ED / customs ke naam par arrest ya case ki dhamki — 'digital arrest' jaisi koi cheez kanoon mein hoti hi nahi.",
      step: "Call kaat do. Asli police phone/video par arrest nahi karti aur paisa safe account mein transfer karne ko kabhi nahi kehti."
    },
    {
      id: "otp-maangna",
      weight: 40,
      test: function (c) {
        /* Negation handle: "OTP share na karein / do not share" = warning, maangna NAHI.
           Isliye sirf asli request pattern pakdo: share KARO / batao / bhejo / dijiye... */
        var askAfter = /\b(otp|pin|cvv|password|passcode)\b[^.!?\n]{0,25}\b(batao|bataiye|share karo|share karein|share kar do|bhejo|bhej do|dijiye|de do|dedo|enter karo|type karo|tell|send|give)\b/;
        var askBefore = /\b(batao|bataiye|bhejo|bhej do|dijiye|de do|share karo|enter karo|send|tell)\b[^.!?\n]{0,25}\b(otp|pin|cvv|password|passcode)\b/;
        var direct = /\b(otp|pin|cvv|password)\b[^.!?\n]{0,15}\b(maang|chahiye|lagega|required|needed)\b/;
        if (askAfter.test(c.t) || askBefore.test(c.t) || direct.test(c.t)) {
          /* "share na karein / share mat karo" wali warning ko request mat samjho */
          if (/(share na|share mat|do not share|don't share|never share|kabhi share na|batao mat|mat batao)/.test(c.t) &&
              !/(batao|bhejo|dijiye|de do)\b(?![^.!?\n]{0,10}\bmat\b)/.test(c.t.replace(/mat batao/g, ""))) {
            return false;
          }
          return true;
        }
        return false;
      },
      reason: "OTP / PIN / CVV / password maanga ja raha hai — bank ya koi asli company ye kabhi nahi maangti.",
      step: "OTP/PIN/CVV kisi ko mat do — bank employee ko bhi nahi. Agar de diya hai to turant bank ke official number par call karke account block karwao."
    },
    {
      id: "guaranteed-return",
      weight: 30,
      test: function (c) {
        return /(guaranteed (return|profit|income)|profit guarantee|return guarantee|paisa double|paise double|double paisa|double money|100% profit|pakka profit|fixed return|roz ka profit|daily profit guarantee|bina risk.*(profit|return|kamai))/.test(c.t);
      },
      reason: "'Guaranteed return / paisa double' ka vaada — asli investment mein return ki guarantee koi nahi de sakta, ye scam ki sabse badi pehchan hai.",
      step: "Guarantee wale vaade par paisa mat lagao. SEBI-registered advisor ke bina trading/investment tips par bharosa mat karo."
    },
    {
      id: "withdrawal-fee",
      weight: 30,
      test: function (c) {
        if (/(withdrawal (tax|fee|charge)|unlock (fee|charge)|processing fee|release fee|clearance fee|conversion fee|security deposit.*withdraw)/.test(c.t)) return true;
        return /(withdraw|nikalne|refund|profit).{0,40}(pehle|pahle|first).{0,30}(bhejo|bhej|pay|deposit|jama)/.test(c.t);
      },
      reason: "Paisa nikalne se pehle 'withdrawal tax / unlock fee / processing fee' bhejne ko kaha ja raha hai — asli profit par aisi pehle-fee nahi lagti, ye paisa phasane ka jaal hai.",
      step: "Withdraw ke naam par pehle koi fee/tax mat bhejo. Fee bhejoge to agli fee maangi jayegi, profit kabhi nahi milega."
    },
    {
      id: "task-job",
      weight: 32,
      test: function (c) {
        var task = /(like.*video|video.*like|youtube task|telegram task|task job|part.?time job|ghar baithe.*(kamai|kaam|earn)|review.*(task|job)|rating task|online task)/.test(c.t);
        var money = /(deposit|security amount|recharge|prepaid task|vip task|advance|roz.*₹|per day|daily earn|₹\s?\d+\s?(per|roz|daily))/.test(c.t);
        return task && money;
      },
      reason: "Video like / task job ke naam par deposit ya prepaid task — pehle chhota paisa dekar bharosa jeetna, phir bada deposit phasana is scam ka pattern hai.",
      step: "Task job ke liye deposit/prepaid task ka paisa mat do. Asli naukri mein kaam se pehle paisa nahi maanga jata."
    },
    {
      id: "upi-collect",
      weight: 30,
      test: function (c) {
        if (/collect request/.test(c.t)) return true;
        return /(paisa|paise|payment|amount).{0,30}(paane|pane|receive|milne|lene).{0,30}(pin|approve|accept|otp)/.test(c.t) ||
               /(receive|paane|pane).{0,25}(ke liye|liye).{0,25}(pin|approve|accept)/.test(c.t);
      },
      reason: "Paisa PAANE ke liye PIN daalne / collect request approve karne ko kaha ja raha hai — PIN sirf paisa BHEJNE par lagta hai, paane par kabhi nahi.",
      step: "Collect request approve mat karo aur paisa paane ke naam par PIN mat daalo — PIN daalte hi paisa katega."
    },
    {
      id: "screen-share",
      weight: 32,
      test: function (c) {
        return /(anydesk|teamviewer|screen ?share|screen sharing|remote access|quick support|rustdesk|airdroid).{0,40}(install|download|karo|kar|code|batao|on karo)?/.test(c.t) &&
               /(anydesk|teamviewer|screen ?share|remote access|quick support|rustdesk)/.test(c.t);
      },
      reason: "AnyDesk / TeamViewer / screen-share app install karne ko kaha ja raha hai — isse saamne wala aapka phone aur bank app sab dekh sakta hai.",
      step: "Kisi ke kehne par screen-share/remote app install mat karo. Install kar liya hai to turant uninstall karo aur bank ko inform karo."
    },
    {
      id: "recovery-fee",
      weight: 32,
      test: function (c) {
        var recovery = /(paisa wapas|paise wapas|refund guarantee|recovery (agent|expert|team|service)|khoya paisa|fasaa paisa|scam ka paisa.*wapas|100% refund)/.test(c.t);
        var fee = /(fee|charge|advance|pehle|pahle|₹|rs\.?|rupee)/.test(c.t);
        return recovery && fee;
      },
      reason: "'Paisa wapas karwane ki guarantee' ke saath pehle fee — recovery ke naam par dobara lootna ek alag scam hai, guarantee koi nahi de sakta.",
      step: "Recovery agent ko advance fee mat do. Scam ki report cybercrime.gov.in ya 1930 par karo — wahi asli raasta hai."
    },
    {
      id: "lottery-prize",
      weight: 32,
      test: function (c) {
        var prize = /(lottery|kbc|kaun banega|prize jeet|lucky draw|jackpot|inaam jeet|crore jeet|winner (ho|ban|chune))/.test(c.t);
        var fee = /(fee|tax|charge|claim|processing|pehle|bhejo|deposit|gst)/.test(c.t);
        return prize && fee;
      },
      reason: "Lottery / prize / KBC jeetne par claim ke liye fee ya tax pehle bhejne ko kaha ja raha hai — bina ticket khareede lottery nahi lagti.",
      step: "Prize claim ke naam par koi fee/tax mat bhejo. Jo lottery aapne kheli hi nahi, uska inaam bhi nahi hota."
    },
    {
      id: "loan-app",
      weight: 30,
      test: function (c) {
        var loan = /(instant loan|loan app|bina documents.*loan|5 minute.*loan|turant loan|personal loan.*app)/.test(c.t);
        var trap = /(contacts? (permission|access)|gallery (permission|access)|photo permission|processing fee|advance fee|pehle fee|membership fee)/.test(c.t);
        return loan && trap;
      },
      reason: "Loan app contacts/gallery permission ya pehle processing fee maang raha hai — aisi apps baad mein photos/contacts se blackmail karti hain.",
      step: "Unknown loan app ko contacts/gallery permission mat do aur loan se pehle fee mat bharo. Sirf RBI-registered bank/NBFC se loan lo."
    },
    {
      id: "crypto-trading-group",
      weight: 30,
      test: function (c) {
        var group = /(trading group|crypto (group|tips|signal)|sure ?shot|jackpot call|option trading|forex (group|tips|signal)|telegram.*(trading|tips|signal))/.test(c.t);
        return group;
      },
      reason: "Crypto/trading group ki 'sure shot tips' — group dikhakar fake profit screenshot se paisa lagwana aam scam hai.",
      step: "Telegram/WhatsApp trading group ke kehne par paisa mat lagao, chahe screenshot kitne bhi asli lagein."
    },
    {
      id: "gift-card-crypto-pay",
      weight: 28,
      test: function (c) {
        return /(gift ?card|google play (card|code)|amazon gift).{0,35}(payment|bhejo|pay|kharid|code)/.test(c.t) ||
               /(bitcoin|btc|usdt|crypto).{0,30}(mein|me|se).{0,20}(bhejo|payment|pay|transfer)/.test(c.t) ||
               /(payment|pay).{0,20}(gift ?card|bitcoin|crypto|usdt)/.test(c.t);
      },
      reason: "Gift card ya crypto mein payment maanga ja raha hai — ye payment wapas nahi aata, isiliye scammer yahi maangte hain.",
      step: "Gift card/crypto mein kisi ko payment mat karo — asli company/agency aise payment kabhi nahi leti."
    },
    {
      id: "family-emergency-secrecy",
      weight: 32,
      test: function (c) {
        var secrecy = /(kisi ko mat batao|kisi ko na batao|secret rakho|ghar par mat batao|chup rakho|don't tell anyone|do not tell)/.test(c.t);
        var emergency = /(accident|hospital|police station|beta|beti|mummy|papa|bhai|behen|dost|kidnap|phas gaya|museebat|emergency)/.test(c.t);
        if (secrecy && emergency) return true;
        return false;
      },
      reason: "Parivar ki emergency batakar 'kisi ko mat batao' kaha ja raha hai — akele mein faisla karwana scammer ki chaal hai taaki koi roke na.",
      step: "Paisa bhejne se pehle parivar ke kisi aur member ko khud call karke sach check karo — secrecy ki shart hi sabse bada signal hai."
    },
    {
      id: "secrecy-only",
      weight: 14,
      test: function (c) {
        var secrecy = /(kisi ko mat batao|kisi ko na batao|secret rakho|ghar par mat batao|don't tell anyone|do not tell)/.test(c.t);
        var emergency = /(accident|hospital|police station|beta|beti|mummy|papa|bhai|behen|dost|kidnap|phas gaya|museebat|emergency)/.test(c.t);
        return secrecy && !emergency;
      },
      reason: "'Kisi ko mat batao' wali secrecy — asli bank/police/company kabhi chhupane ko nahi kehti.",
      step: "Jo bhi ho raha hai, kisi apne ko batao. Secrecy toot-te hi scam aksar wahi ruk jata hai."
    },
    {
      id: "fake-brand-domain",
      weight: 30,
      test: function (c) {
        return c.domains.some(function (d) {
          if (isOfficial(d)) return false;
          var host = d.replace(/\.(com|in|co\.in|net|org|xyz|top|click|online|site|info|live|app)$/, "");
          return BRAND_TOKENS.some(function (b) { return host.indexOf(b) !== -1; });
        });
      },
      reason: "Link mein bank/brand ka naam hai lekin domain official nahi hai — naam jaisa dikhne wala fake domain login/OTP churane ke liye banta hai.",
      step: "Link par click karke login mat karo. Bank ki app ya card ke peeche likha official number/website khud type karke kholo."
    },
    {
      id: "short-link",
      weight: 18,
      test: function (c) {
        if (/\b(bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly|shorturl\.at|is\.gd|rebrand\.ly|t\.me|wa\.me|telegram\.me)\b/.test(c.t)) return true;
        return c.domains.some(function (d) {
          return /\.(xyz|top|click|online|site|live|fun|buzz|work|rest)$/.test(d) && !isOfficial(d);
        });
      },
      reason: "Chhota/unknown link (bit.ly, t.me, wa.me ya .xyz/.top/.click jaisa domain) — asli jagah chhupakar fake page par le jaane ka tareeka hai.",
      step: "Unknown short link mat kholo, khaas taur par jab saath mein paisa/OTP/login ki baat ho."
    },
    {
      id: "urgency",
      weight: 15,
      test: function (c) {
        return /(abhi bhejo|abhi transfer|turant (bhejo|pay|transfer|karo)|account (band|block|freeze|close) ho|last chance|aakhri mauka|minutes? (mein|me|ke andar)|ghante (mein|ke andar).*(band|block|freeze|arrest)|immediately|urgent|jaldi karo|time khatm|aaj hi (bhejo|pay|karo))/.test(c.t);
      },
      reason: "Bahut zyada jaldi machayi ja rahi hai ('abhi bhejo', 'account band ho jayega', 'last chance') — sochne ka time na dena scam ki pehchan hai.",
      step: "Jaldi ke dabav mein paisa mat bhejo. Ruko, saans lo, aur kisi apne se baat karke phir faisla karo."
    }
  ];

  /* ---------------- Safe signals (score kam karte hain) ---------------- */
  var SAFE_SIGNALS = [
    {
      id: "otp-warning",
      weight: -15,
      test: function (c) {
        return /(do not share|don't share|never share|share na karein|share mat|kabhi share na|otp.*mat batao|bank kabhi.*(otp|pin).*(nahi|na) maang|kabhi (otp|pin).*nahi maang)/.test(c.t);
      },
      reason: "Message mein 'OTP share na karein' jaisi warning hai — ye asli bank alert ki pehchan hai, scam ki nahi."
    },
    {
      id: "official-domain",
      weight: -12,
      test: function (c) {
        return c.domains.some(isOfficial);
      },
      reason: "Link official domain par hai (jaise sbi.co.in / gov.in) — ye ek achha signal hai, phir bhi link khud type karke kholna sabse safe hai."
    }
  ];

  var BAND_STEPS = {
    "Kam Risk": [
      "Bade risk signals nahi mile, phir bhi OTP/PIN kabhi kisi ko mat do.",
      "Link par jaana ho to official website/app khud kholo, message wale link se nahi.",
      "Shak ho to bank ke official number par khud call karke confirm karo."
    ],
    "Risky": [
      "Abhi paisa mat bhejo aur koi link mat kholo — pehle ruk kar check karo.",
      "Jo company/bank ka naam liya gaya hai, uske official number par khud call karke sach pata karo.",
      "Kisi apne ko ye message dikhao — dusri nazar aksar scam pakad leti hai.",
      "Scam lage to 1930 par call karo ya cybercrime.gov.in par report karo."
    ],
    "Zyada Khatra": [
      "Paisa bilkul mat bhejo, OTP/PIN mat do, link mat kholo, app install mat karo.",
      "Call/message band karo — jawab dene se scammer aur dabav banayega.",
      "Agar paisa bhej diya hai to turant 1930 par call karo aur bank ko inform karo — pehle ghante sabse keemti hote hain.",
      "cybercrime.gov.in par report karo aur screenshot saboot ke roop mein rakho."
    ]
  };

  function bandFor(score) {
    if (score >= 65) return "Zyada Khatra";
    if (score >= 30) return "Risky";
    return "Kam Risk";
  }

  /* ---------------- Core: analyzeRisk ---------------- */
  function analyzeRisk(text) {
    var raw = (text === null || text === undefined) ? "" : String(text);
    if (!raw.trim()) {
      return {
        score: 0,
        band: "Kam Risk",
        reasons: ["Koi text nahi diya gaya — check karne ke liye woh message yahan paste karo jo aapko aaya hai."],
        steps: ["SMS, WhatsApp ya call par boli gayi baat yahan likho, phir check karo."]
      };
    }

    var ctx = { raw: raw, t: raw.toLowerCase(), domains: extractDomains(raw) };
    var score = 0;
    var reasons = [];
    var steps = [];
    var hitIds = {};

    RULES.forEach(function (rule) {
      var hit = false;
      try { hit = !!rule.test(ctx); } catch (e) { hit = false; }
      if (hit) {
        hitIds[rule.id] = true;
        score += rule.weight;
        reasons.push(rule.reason);
        if (rule.step && steps.indexOf(rule.step) === -1) steps.push(rule.step);
      }
    });

    SAFE_SIGNALS.forEach(function (sig) {
      /* Scammer warning quote karke OTP maange to warning ka minus nahi lagega */
      if (sig.id === "otp-warning" && hitIds["otp-maangna"]) return;
      var hit = false;
      try { hit = !!sig.test(ctx); } catch (e) { hit = false; }
      if (hit) {
        score += sig.weight; /* negative */
        reasons.push(sig.reason);
      }
    });

    score = Math.max(0, Math.min(100, Math.round(score)));
    var band = bandFor(score);

    if (reasons.length === 0) {
      reasons.push("Is text mein koi bada risk signal nahi mila — na paisa/OTP ki maang, na dhamki, na unknown link.");
    }

    /* Band ke steps jodo (rule-steps pehle, phir band-steps, kul max 6) */
    BAND_STEPS[band].forEach(function (s) {
      if (steps.indexOf(s) === -1) steps.push(s);
    });
    steps = steps.slice(0, 6);

    return { score: score, band: band, reasons: reasons, steps: steps };
  }

  /* ---------------- DOM wiring: initChecker ---------------- */
  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  var BAND_CLASS = {
    "Kam Risk": "risk-low",
    "Risky": "risk-mid",
    "Zyada Khatra": "risk-high"
  };

  function renderResult(container, result) {
    var bandKey = result.band === "Kam Risk" ? "low" : result.band === "Risky" ? "mid" : "high";
    container.setAttribute("data-band", bandKey);
    var empty = container.querySelector(".checker-result-empty");
    var body = container.querySelector(".checker-result-body");
    if (!body) { container.textContent = result.band + " — " + result.score + "/100"; return; }
    if (empty) empty.hidden = true;
    body.hidden = false;
    var scoreEl = container.querySelector(".checker-score-value");
    if (scoreEl) scoreEl.textContent = result.score;
    var fill = container.querySelector(".checker-score-fill");
    if (fill) {
      var circ = 226.2;
      fill.style.strokeDasharray = circ;
      fill.style.strokeDashoffset = circ * (1 - result.score / 100);
    }
    var bandEl = container.querySelector(".checker-band");
    if (bandEl) bandEl.textContent = result.band + " — " + result.score + "/100";
    var reasonsEl = container.querySelector(".checker-reasons");
    if (reasonsEl) reasonsEl.innerHTML = result.reasons.map(function (r) {
      return "<li>" + escapeHtml(r) + "</li>";
    }).join("");
    var stepsEl = container.querySelector(".checker-next-steps");
    if (stepsEl) stepsEl.innerHTML = result.steps.map(function (s) {
      return "<li>" + escapeHtml(s) + "</li>";
    }).join("");
    if (!container.querySelector(".checker-disclaimer")) {
      var p = document.createElement("p");
      p.className = "checker-disclaimer";
      p.textContent = "Ye risk signals hain, final faisla nahi. Shak ho to 1930 par call karo ya cybercrime.gov.in par report karo. Aapka text is browser se bahar kahin nahi gaya.";
      container.appendChild(p);
    }
    container.hidden = false;
  }

  function initChecker() {
    if (typeof document === "undefined") return false;
    var input = document.getElementById("checkerInput");
    var btn = document.getElementById("checkerBtn");
    var resultBox = document.getElementById("checkerResult");
    if (!input || !btn || !resultBox) return false;
    if (btn.dataset && btn.dataset.checkerWired === "1") return true; /* idempotent */
    if (btn.dataset) btn.dataset.checkerWired = "1";

    if (!resultBox.getAttribute("aria-live")) {
      resultBox.setAttribute("aria-live", "polite");
    }

    function run() {
      renderResult(resultBox, analyzeRisk(input.value));
    }

    btn.addEventListener("click", run);
    input.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run();
    });

    var exampleBtns = document.querySelectorAll("[data-example]");
    Array.prototype.forEach.call(exampleBtns, function (b) {
      b.addEventListener("click", function () {
        var key = b.getAttribute("data-example");
        if (key && EXAMPLES[key]) {
          input.value = EXAMPLES[key];
          run();
          input.focus();
        }
      });
    });

    return true;
  }

  /* ---------------- Exports ---------------- */
  var api = {
    analyzeRisk: analyzeRisk,
    EXAMPLES: EXAMPLES,
    EXAMPLE_EXPECTED: EXAMPLE_EXPECTED,
    initChecker: initChecker
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api; /* Node tests ke liye */
  }
  global.ScamRadarChecker = api;
  global.analyzeRisk = analyzeRisk;
  global.initChecker = initChecker;

  /* Browser me elements maujood hon to khud wire ho jao (guarded, idempotent).
     Leader app.js se initChecker() dobara call kare to bhi double-wiring nahi hogi. */
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initChecker);
    } else {
      initChecker();
    }
  }
})(typeof window !== "undefined" ? window : globalThis);

if (typeof document !== "undefined") {

    (function () {
      var search = document.getElementById('dictSearch');
      var grid = document.getElementById('dictGrid');
      var empty = document.getElementById('dictEmpty');
      var count = document.getElementById('dictCount');
      if (!search || !grid) return;
      var chips = Array.prototype.slice.call(document.querySelectorAll('#dictionary [data-filter]'));
      var cards = Array.prototype.slice.call(grid.querySelectorAll('.dict-card'));
      var activeFilter = 'all';

      function apply() {
        var q = search.value.trim().toLowerCase();
        var visible = 0;
        cards.forEach(function (card) {
          var matchFilter = activeFilter === 'all' || card.getAttribute('data-category') === activeFilter;
          var haystack = (card.getAttribute('data-search') || '') + ' ' + card.textContent.toLowerCase();
          var matchSearch = !q || haystack.indexOf(q) !== -1;
          var show = matchFilter && matchSearch;
          card.hidden = !show;
          if (show) visible++;
        });
        if (empty) empty.classList.toggle('dict-show', visible === 0);
        if (count) count.textContent = visible + (visible === 1 ? ' entry dikh rahi hai' : ' entries dikh rahi hain');
      }

      chips.forEach(function (chip) {
        chip.addEventListener('click', function () {
          activeFilter = chip.getAttribute('data-filter');
          chips.forEach(function (c) { c.setAttribute('aria-pressed', c === chip ? 'true' : 'false'); });
          apply();
        });
      });
      search.addEventListener('input', apply);
      apply();
    })();
  
}
if (typeof document !== "undefined") {

(function () {
  var summary = document.getElementById('checklistSummary');
  if (!summary) return;
  var title = document.getElementById('checklistSummaryTitle');
  var text = document.getElementById('checklistSummaryText');
  var count = document.getElementById('checklistCount');
  var inputs = document.querySelectorAll('#checklist .checklist-input');
  function update() {
    var n = 0;
    inputs.forEach(function (i) { if (i.checked) n++; });
    if (count) count.textContent = n;
    if (n === 0) {
      summary.setAttribute('data-level', '0');
      title.textContent = 'Abhi koi red flag nahi chuna';
      text.textContent = 'Upar jo baatein aapke saath ho rahi hain, un par tick karo. Result yahi dikhega.';
    } else if (n <= 2) {
      summary.setAttribute('data-level', 'mid');
      title.textContent = 'Savdhaan — ' + n + ' red flag mila';
      text.textContent = 'Ye nishani theek nahi hai. Paisa bhejne se pehle ruko, khud official number par call karke jaanch karo, aur ghar me kisi ko batao.';
    } else {
      summary.setAttribute('data-level', 'high');
      title.textContent = 'Ruk jao — paisa mat bhejo';
      text.textContent = n + ' red flag ek saath matlab ye lagbhag pakka scam hai. Call/chat band karo, kuch mat bhejo. Agar paisa ja chuka hai to neeche wala "Pehla 1 ghanta" wala hissa abhi padho aur 1930 par call karo.';
    }
  }
  inputs.forEach(function (i) { i.addEventListener('change', update); });
  update();
})();

}
/* Reveal on scroll (JS se class lagti hai, no-JS par content dikhta hai) */
(function () {
  if (typeof window === "undefined" || typeof document === "undefined") return;
  if (!("IntersectionObserver" in window)) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  var els = document.querySelectorAll(
    ".hist-card,.pat-card,.dict-card,.act-item,.act-step,.fam-card,.price-card,.faq-item,.hero-stat"
  );
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (e.isIntersecting) { e.target.classList.add("is-in"); io.unobserve(e.target); }
    });
  }, { threshold: 0.08 });
  els.forEach(function (el) { el.classList.add("reveal"); io.observe(el); });
})();
