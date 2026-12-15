(function () {
  "use strict";

  const C = window.RVTMateCrypto;
  const HISTORY_STORAGE_KEY = "rvtmate_trial_history_v1";

  let selectedKeyText = null;
  let unlockedKey = null;
  let verifiedSingleReq = null;
  let lastIssuedSingle = null;
  let batchFiles = [];

  const state = {
    singleType: "TRIAL",
    batchType: "TRIAL",
    singleVersions: new Set(C.SUPPORTED_REVIT_VERSIONS),
    batchVersions: new Set(C.SUPPORTED_REVIT_VERSIONS),
  };

  // =========================================================================
  // SERVICE WORKER REGISTRATION (100% OFFLINE AIRPLANE MODE SUPPORT)
  // =========================================================================
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./sw.js").catch(() => {});
    });
  }

  // =========================================================================
  // DOM HELPERS
  // =========================================================================
  const $ = (id) => document.getElementById(id);

  function showBox(el, kind, html) {
    el.className = `info-box ${kind}`;
    el.innerHTML = html;
    el.classList.remove("hidden");
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function addDaysUtcIso(days) {
    const d = new Date(Date.now() + days * 86400000);
    return d.toISOString().slice(0, 10);
  }

  function safeFilename(name) {
    return (name || "Customer").trim().replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "") || "Customer";
  }

  // =========================================================================
  // LOCAL TRIAL HISTORY (STORED ON IPHONE ONLY — NEVER STORES KEYS/PASSWORDS)
  // =========================================================================
  function loadHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  function saveHistory(map) {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(map));
    } catch (_) {}
  }

  function recordTrialHistory(req, res) {
    if (res.licenseType !== "TRIAL") return;
    const map = loadHistory();
    map[req.deviceHistoryKey] = {
      licenseId: res.licenseId,
      machineId: req.machineId,
      customer: res.customerName,
      issuedUtc: C.formatUtcTicks(res.issuedUtcTicks),
      expiresUtc: C.formatUtcTicks(res.expiresUtcTicks),
    };
    saveHistory(map);
    renderHistory();
  }

  function findTrialHistory(req) {
    const map = loadHistory();
    return map[req.deviceHistoryKey] || null;
  }

  function renderHistory() {
    const container = $("historyList");
    const map = loadHistory();
    const entries = Object.entries(map);
    if (entries.length === 0) {
      container.innerHTML = `<div class="info-box neutral" style="margin-top:0;">لا توجد رخص Trial صادرة من هذا الآيفون حتى الآن.</div>`;
      return;
    }
    entries.sort((a, b) => (b[1].issuedUtc || "").localeCompare(a[1].issuedUtc || ""));
    container.innerHTML = entries
      .map(
        ([, item]) => `
        <div class="history-item">
          <div style="font-weight:700;margin-bottom:4px;">${escapeHtml(item.customer)}</div>
          <div class="kv">
            <div class="k">Machine</div><div class="v">${escapeHtml(item.machineId)}</div>
            <div class="k">Issued</div><div class="v">${escapeHtml(item.issuedUtc)}</div>
            <div class="k">Expires</div><div class="v">${escapeHtml(item.expiresUtc)}</div>
            <div class="k">License ID</div><div class="v">${escapeHtml(item.licenseId)}</div>
          </div>
        </div>`
      )
      .join("");
  }

  // =========================================================================
  // TABS
  // =========================================================================
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.dataset.tab;
      ["single", "batch", "history"].forEach((t) => {
        $(`tab-${t}`).classList.toggle("hidden", t !== target);
      });
      if (target === "history") renderHistory();
    });
  });

  // =========================================================================
  // REVIT VERSION CHIPS & LICENSE TYPE SEGMENTS
  // =========================================================================
  function buildRevitChips(containerId, versionSet) {
    const el = $(containerId);
    el.innerHTML = "";
    for (const v of C.SUPPORTED_REVIT_VERSIONS) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "chip" + (versionSet.has(v) ? " active" : "");
      b.textContent = v;
      b.addEventListener("click", () => {
        if (versionSet.has(v)) {
          if (versionSet.size === 1) return; // keep at least 1
          versionSet.delete(v);
          b.classList.remove("active");
        } else {
          versionSet.add(v);
          b.classList.add("active");
        }
      });
      el.appendChild(b);
    }
  }

  function setupTypeSegment(segId, expiryWrapId, expiryInputId, stateKey) {
    const seg = $(segId);
    const wrap = $(expiryWrapId);
    const dateInput = $(expiryInputId);
    dateInput.value = addDaysUtcIso(365);

    seg.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => {
        seg.querySelectorAll("button").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state[stateKey] = btn.dataset.type;
        wrap.classList.toggle("hidden", state[stateKey] !== "SUBSCRIPTION");
      });
    });

    wrap.querySelectorAll(".presets button").forEach((pBtn) => {
      pBtn.addEventListener("click", () => {
        dateInput.value = addDaysUtcIso(Number(pBtn.dataset.days));
      });
    });
  }

  buildRevitChips("singleRevitChips", state.singleVersions);
  buildRevitChips("batchRevitChips", state.batchVersions);
  setupTypeSegment("singleTypeSeg", "singleExpiryWrap", "singleExpiryDate", "singleType");
  setupTypeSegment("batchTypeSeg", "batchExpiryWrap", "batchExpiryDate", "batchType");

  // =========================================================================
  // STEP 1: PRIVATE KEY FILE & UNLOCK / LOCK
  // =========================================================================
  $("togglePwdBtn").addEventListener("click", () => {
    const inp = $("keyPassword");
    inp.type = inp.type === "password" ? "text" : "password";
  });

  $("keyFileInput").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const pkg = C.parsePrivateKeyFileText(text);
      selectedKeyText = text;
      $("keyFileLabel").textContent = `✅ ${file.name} (${pkg.keyId})`;
      $("keyMsg").classList.add("hidden");
    } catch (err) {
      selectedKeyText = null;
      $("keyFileLabel").textContent = "📂 اختر ملف المفتاح من On My iPhone";
      showBox($("keyMsg"), "err", `❌ ${escapeHtml(err.message)}`);
    }
  });

  $("unlockKeyBtn").addEventListener("click", async () => {
    const btn = $("unlockKeyBtn");
    const msg = $("keyMsg");
    if (!selectedKeyText) {
      showBox(msg, "warn", "⚠️ اختر ملف المفتاح السري المشفّر أولاً.");
      return;
    }
    const pwd = $("keyPassword").value;
    if (!pwd) {
      showBox(msg, "warn", "⚠️ اكتب أو الصق كلمة سر المفتاح.");
      return;
    }

    btn.disabled = true;
    btn.textContent = "⏳ جاري فك المفتاح (600,000 لفة)...";
    msg.classList.add("hidden");

    try {
      const t0 = performance.now();
      unlockedKey = await C.unlockPrivateKey(selectedKeyText, pwd);
      const ms = Math.round(performance.now() - t0);

      // Immediately clear password field & raw key text from memory
      $("keyPassword").value = "";
      $("keyPassword").type = "password";
      selectedKeyText = null;
      $("keyFileInput").value = "";

      $("unlockedKeyId").textContent = `${unlockedKey.keyId} (${ms} ms)`;
      $("unlockedKeyFp").textContent = unlockedKey.publicKeyFingerprint;
      $("keyUnlockForm").classList.add("hidden");
      $("keyUnlockedView").classList.remove("hidden");
      $("keyBadge").className = "badge ok";
      $("keyBadge").textContent = "جاهز للتوقيع";
      $("keyStatusPill").className = "pill";
      $("keyStatusPill").textContent = "🔓 مفتوح";
    } catch (err) {
      unlockedKey = null;
      showBox(msg, "err", `❌ ${escapeHtml(err.message)}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "🔓 فتح المفتاح للعمل";
    }
  });

  $("lockKeyBtn").addEventListener("click", () => {
    unlockedKey = null;
    selectedKeyText = null;
    $("keyPassword").value = "";
    $("keyFileLabel").textContent = "📂 اختر ملف المفتاح من On My iPhone";
    $("keyUnlockedView").classList.add("hidden");
    $("keyUnlockForm").classList.remove("hidden");
    $("keyMsg").classList.add("hidden");
    $("keyBadge").className = "badge warn";
    $("keyBadge").textContent = "غير مفتوح";
    $("keyStatusPill").className = "pill locked";
    $("keyStatusPill").textContent = "🔒 مقفول";
  });

  // =========================================================================
  // STEP 2: ACTIVATION REQUEST PARSING & DUAL-TPM VERIFICATION
  // =========================================================================
  let verifyTimer = null;

  async function verifySingleRequestText(text) {
    const badge = $("reqBadge");
    const box = $("reqVerifyBox");
    verifiedSingleReq = null;

    if (!text || !text.trim()) {
      badge.className = "badge info";
      badge.textContent = "في الانتظار";
      box.classList.add("hidden");
      return;
    }

    badge.className = "badge info";
    badge.textContent = "جاري التحقق...";

    try {
      const req = await C.parseAndVerifyActivationRequest(text);
      verifiedSingleReq = req;
      const prevTrial = findTrialHistory(req);

      let trialBadgeText = "";
      let boxKind = "ok";
      if (!req.hasSignedTrialStatus) {
        trialBadgeText = "V4 (مدفوع/دائم فقط — الترايل يتطلب V5/V6)";
      } else if (req.trialEligibilityClosed || req.trialConsumed) {
        trialBadgeText = "❌ غير مؤهل للـ Trial (مستهلك مسبقاً)";
        boxKind = "warn";
      } else if (prevTrial) {
        trialBadgeText = `⚠️ تحذير: تم إصدار Trial سابقاً من هذا الآيفون (${prevTrial.customer} — ${prevTrial.issuedUtc})`;
        boxKind = "warn";
      } else {
        trialBadgeText = "✅ مؤهل للـ Free Trial (30 يوم)";
      }

      let tpmHardwareText = "غير محدد (طلب قديم V" + req.requestVersion + ")";
      if (req.hasSignedTpmSpecVersion) {
        if (req.isNoTpmEnterprise) {
          tpmHardwareText = "⚠️ بدون TPM (Enterprise Software KSP — يتطلب موافقتك لإصدار رخصة V4)";
          if (boxKind === "ok") boxKind = "warn";
        } else if (req.isLegacyTpm12) {
          tpmHardwareText = "⚠️ TPM 1.2 (جهاز شركة قديم — مفاتيح هاردوير + ساعة جلسة)";
          if (boxKind === "ok") boxKind = "warn";
        } else {
          tpmHardwareText = `✅ TPM ${req.tpmSpecVersion} (ساعة هاردوير دائمة)`;
        }
      }

      badge.className = (req.isLegacyTpm12 || req.isNoTpmEnterprise) ? "badge warn" : "badge ok";
      badge.textContent = req.isNoTpmEnterprise
        ? `V${req.requestVersion} · NO-TPM ⚠️`
        : (req.hasSignedTpmSpecVersion
            ? `V${req.requestVersion} · TPM ${req.tpmSpecVersion} ✓`
            : `V${req.requestVersion} موثّق ✓`);

      showBox(
        box,
        boxKind,
        `<div><strong>✅ توقيع Dual-TPM RSA-2048 سليم 100%</strong></div>
         <div class="kv">
           <div class="k">Machine ID</div><div class="v">${escapeHtml(req.machineId)}</div>
           <div class="k">Created UTC</div><div class="v">${escapeHtml(C.formatUtcTicks(req.createdUtcTicks))}</div>
           <div class="k">شريحة TPM</div><div class="v" style="direction:rtl;text-align:right;font-family:inherit;">${escapeHtml(tpmHardwareText)}</div>
           <div class="k">حالة Trial</div><div class="v" style="direction:rtl;text-align:right;font-family:inherit;">${escapeHtml(trialBadgeText)}</div>
         </div>`
      );
    } catch (err) {
      badge.className = "badge err";
      badge.textContent = "مرفوض ✕";
      showBox(box, "err", `❌ ${escapeHtml(err.message)}`);
    }
  }

  $("reqFileInput").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const text = await file.text();
    $("reqTextInput").value = text;
    await verifySingleRequestText(text);
    $("reqFileInput").value = "";
  });

  $("pasteReqBtn").addEventListener("click", async () => {
    try {
      const clip = await navigator.clipboard.readText();
      if (!clip || !clip.trim()) {
        showBox($("reqVerifyBox"), "warn", "⚠️ الحافظة فارغة — انسخ نص ملف الـ Request أولاً.");
        return;
      }
      $("reqTextInput").value = clip;
      await verifySingleRequestText(clip);
    } catch (_) {
      showBox($("reqVerifyBox"), "warn", "⚠️ اضغط مطولاً داخل المربع بالأسفل واختر Paste / لصق.");
      $("reqTextInput").focus();
    }
  });

  $("reqTextInput").addEventListener("input", () => {
    clearTimeout(verifyTimer);
    verifyTimer = setTimeout(() => verifySingleRequestText($("reqTextInput").value), 250);
  });

  // =========================================================================
  // FILE SHARE / DOWNLOAD HELPERS (IPHONE FILES & USB-C FLASH DRIVE READY)
  // =========================================================================
  async function shareOrDownloadFile(filename, contentBytes, mimeType) {
    const blob = new Blob([contentBytes], { type: mimeType });
    const file = new File([blob], filename, { type: mimeType });

    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      try {
        await navigator.share({ files: [file], title: filename });
        return;
      } catch (err) {
        if (err && err.name === "AbortError") return;
      }
    }

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }

  // =========================================================================
  // STEP 3: ISSUE SINGLE LICENSE
  // =========================================================================
  $("issueSingleBtn").addEventListener("click", async () => {
    const resBox = $("singleResultBox");
    resBox.classList.remove("hidden");

    if (!unlockedKey) {
      showBox(resBox, "warn", "⚠️ افتح مفتاح الإنتاج السري في الخطوة (1) أولاً.");
      return;
    }
    if (!verifiedSingleReq) {
      showBox(resBox, "warn", "⚠️ اختر أو الصق ملف Activation Request سليم أولاً.");
      return;
    }
    const customer = $("customerInput").value.trim();
    if (!customer) {
      showBox(resBox, "warn", "⚠️ اكتب اسم العميل أو الشركة.");
      $("customerInput").focus();
      return;
    }

    if (state.singleType === "TRIAL") {
      const prev = findTrialHistory(verifiedSingleReq);
      if (prev) {
        const proceed = window.confirm(
          `تحذير: تم إصدار Free Trial لهذا الجهاز سابقاً (${prev.customer} في ${prev.issuedUtc}). هل تريد الإلغاء؟\nاضغط OK للمنع، أو Cancel للاستمرار على مسؤوليتك.`
        );
        if (proceed) {
          showBox(resBox, "warn", "تم إيقاف الإصدار لمنع تكرار الترايل.");
          return;
        }
      }
    }

    let allowEnterpriseNoTpm = false;
    if (verifiedSingleReq.isNoTpmEnterprise) {
      const approved = window.confirm(
        "⚠️ جهاز بدون شريحة TPM (Enterprise No-TPM)\n\n" +
        "هذا الجهاز لا يحتوي على TPM مفعّل (Microsoft Software KSP).\n" +
        "• أجهزة TPM 2.0 مرفوض تشغيل هذه الرخصة عليها تماماً (Zero-Downgrade).\n" +
        "• باقي طبقات الحماية (C++ Native + بصمة الهاردوير + DPAPI + كشف ترجيع الساعة) مفعّلة بالكامل.\n\n" +
        "هل توافق صراحةً على إصدار رخصة Enterprise V4 (SOFTWARE_KSP) لهذا الجهاز؟"
      );
      if (!approved) {
        showBox(resBox, "warn", "تم الإلغاء (لم تتم الموافقة على وضع Enterprise No-TPM).");
        return;
      }
      allowEnterpriseNoTpm = true;
    }

    const btn = $("issueSingleBtn");
    btn.disabled = true;
    btn.textContent = "⏳ جاري التوقيع بـ RSA-4096...";

    try {
      const res = await C.issueLicense({
        unlockedKey,
        customerName: customer,
        activationRequest: verifiedSingleReq,
        licenseType: state.singleType,
        expiryDateYyyyMmDd: $("singleExpiryDate").value,
        allowedRevitVersions: Array.from(state.singleVersions),
        allowEnterpriseNoTpm,
      });
      lastIssuedSingle = res;
      recordTrialHistory(verifiedSingleReq, res);

      const expLabel = res.expiresUtcTicks === 0n ? "دائم (Perpetual)" : C.formatUtcTicks(res.expiresUtcTicks);
      resBox.className = "info-box ok";
      resBox.innerHTML = `
        <div style="font-weight:700;font-size:14px;margin-bottom:6px;">✅ تم إصدار وتوقيع RVTMate.lic بنجاح!</div>
        <div class="kv">
          <div class="k">النوع</div><div class="v">${escapeHtml(res.licenseType)}</div>
          <div class="k">العميل</div><div class="v" style="direction:rtl;text-align:right;font-family:inherit;">${escapeHtml(res.customerName)}</div>
          <div class="k">Machine</div><div class="v">${escapeHtml(res.machineId)}</div>
          <div class="k">Revit</div><div class="v">${escapeHtml(res.revitVersions.join(", "))}</div>
          <div class="k">الانتهاء</div><div class="v">${escapeHtml(expLabel)}</div>
          <div class="k">License ID</div><div class="v">${escapeHtml(res.licenseId)}</div>
        </div>
        <div class="row" style="margin-top:12px;">
          <button type="button" class="btn btn-ok" id="saveSingleLicBtn">💾 حفظ / مشاركة RVTMate.lic</button>
          <button type="button" class="btn btn-secondary btn-sm" id="copySingleLicBtn">📋 نسخ</button>
        </div>`;

      $("saveSingleLicBtn").addEventListener("click", () => {
        const bytes = new TextEncoder().encode(lastIssuedSingle.licenseText);
        shareOrDownloadFile("RVTMate.lic", bytes, "text/plain;charset=utf-8");
      });

      $("copySingleLicBtn").addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(lastIssuedSingle.licenseText);
          $("copySingleLicBtn").textContent = "✅ تم النسخ";
          setTimeout(() => { $("copySingleLicBtn").textContent = "📋 نسخ"; }, 2000);
        } catch (_) {}
      });
    } catch (err) {
      showBox(resBox, "err", `❌ ${escapeHtml(err.message)}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "✍️ إصدار وتوقيع RVTMate.lic";
    }
  });

  // =========================================================================
  // BATCH MODE
  // =========================================================================
  $("batchFileInput").addEventListener("change", (e) => {
    batchFiles = Array.from(e.target.files || []);
    $("batchCountBadge").textContent = `${batchFiles.length} ملف`;
    $("batchFileLabel").textContent =
      batchFiles.length > 0
        ? `✅ تم تحديد ${batchFiles.length} ملف Request`
        : "📂 اختر ملفات الـ Request (يمكن تحديد عدة ملفات معاً)";
  });

  $("issueBatchBtn").addEventListener("click", async () => {
    const resBox = $("batchResultBox");
    resBox.classList.remove("hidden");

    if (!unlockedKey) {
      showBox(resBox, "warn", "⚠️ افتح مفتاح الإنتاج السري في الخطوة (1) أولاً.");
      return;
    }
    if (batchFiles.length === 0) {
      showBox(resBox, "warn", "⚠️ اختر ملفات الـ Request أولاً.");
      return;
    }
    const company = $("batchCompanyInput").value.trim();
    if (!company) {
      showBox(resBox, "warn", "⚠️ اكتب اسم الشركة للدفعة.");
      $("batchCompanyInput").focus();
      return;
    }

    const btn = $("issueBatchBtn");
    btn.disabled = true;
    btn.textContent = `⏳ جاري توقيع ${batchFiles.length} جهاز...`;

    const zipEntries = [];
    const reportLines = [
      `RVTMate Batch License Report - ${new Date().toISOString()}`,
      `Company: ${company}`,
      `Type: ${state.batchType}`,
      "",
    ];
    let okCount = 0;
    let failCount = 0;

    let batchNoTpmApproved = null;

    try {
      for (const file of batchFiles) {
        const stem = file.name.replace(/\.txt$/i, "");
        try {
          const text = await file.text();
          const req = await C.parseAndVerifyActivationRequest(text);
          if (state.batchType === "TRIAL" && findTrialHistory(req)) {
            throw new Error("Blocked: Trial already issued for this device in local history.");
          }
          if (req.isNoTpmEnterprise && batchNoTpmApproved === null) {
            batchNoTpmApproved = window.confirm(
              "⚠️ الدفعة تحتوي على أجهزة بدون شريحة TPM (Enterprise No-TPM).\n\n" +
              "هل توافق صراحةً على إصدار رخص Enterprise V4 (SOFTWARE_KSP) لهذه الأجهزة داخل هذه الدفعة؟"
            );
          }
          const label = batchFiles.length > 1 ? `${company} - ${stem}` : company;
          const res = await C.issueLicense({
            unlockedKey,
            customerName: label,
            activationRequest: req,
            licenseType: state.batchType,
            expiryDateYyyyMmDd: $("batchExpiryDate").value,
            allowedRevitVersions: Array.from(state.batchVersions),
            allowEnterpriseNoTpm: Boolean(batchNoTpmApproved),
          });
          recordTrialHistory(req, res);

          const folder = `${safeFilename(stem)}_${req.machineId}`;
          zipEntries.push({
            path: `${folder}/RVTMate.lic`,
            data: new TextEncoder().encode(res.licenseText),
          });
          okCount++;
          const tpmTag = req.hasSignedTpmSpecVersion ? `TPM ${req.tpmSpecVersion}` : `V${req.requestVersion}`;
          reportLines.push(`[OK]   ${file.name} | ${req.machineId} | ${tpmTag} | ${res.licenseId}`);
        } catch (err) {
          failCount++;
          reportLines.push(`[FAIL] ${file.name} | ${err.message}`);
        }
      }

      zipEntries.push({
        path: "BATCH_REPORT.txt",
        data: new TextEncoder().encode(reportLines.join("\n") + "\n"),
      });

      const zipBytes = C.buildZipArchive(zipEntries);
      const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 13);
      const zipName = `RVTMate_Batch_${safeFilename(company)}_${stamp}.zip`;

      resBox.className = okCount > 0 ? "info-box ok" : "info-box err";
      resBox.innerHTML = `
        <div style="font-weight:700;margin-bottom:6px;">
          النتيجة: ✅ نجح ${okCount} — ❌ فشل ${failCount}
        </div>
        <pre class="mono" style="white-space:pre-wrap;font-size:11px;margin:6px 0 10px;max-height:160px;overflow:auto;">${escapeHtml(reportLines.slice(4).join("\n"))}</pre>
        ${okCount > 0 ? `<button type="button" class="btn btn-ok" id="saveBatchZipBtn">📦 حفظ / مشاركة ${escapeHtml(zipName)}</button>` : ""}`;

      if (okCount > 0) {
        $("saveBatchZipBtn").addEventListener("click", () => {
          shareOrDownloadFile(zipName, zipBytes, "application/zip");
        });
      }
    } catch (err) {
      showBox(resBox, "err", `❌ ${escapeHtml(err.message)}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "⚡ توقيع الدفعة وتحميل ملف ZIP";
    }
  });

  // =========================================================================
  // HISTORY EXPORT
  // =========================================================================
  $("exportHistoryBtn").addEventListener("click", () => {
    const map = loadHistory();
    const lines = ["RVTMATE-TRIAL-ISSUE-HISTORY-V1"];
    for (const [devKey, item] of Object.entries(map)) {
      lines.push(`${devKey}|${item.licenseId}|${item.issuedUtc}|${item.expiresUtc}|${item.customer}`);
    }
    const bytes = new TextEncoder().encode(lines.join("\n") + "\n");
    shareOrDownloadFile("TrialIssueHistory.v1.txt", bytes, "text/plain;charset=utf-8");
  });

  renderHistory();
})();
