/* Q-Migrate Demo Console — offline vanilla JS (no external dependencies) */
'use strict';

const state = { snapshot: null, records: [], audit: null };
let bannerTimer = null;

const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

function shortHash(hash, n = 12) {
  if (!hash) return '—';
  return String(hash).slice(0, n);
}

function fmtTs(ts) {
  if (!ts) return '—';
  return String(ts).replace('T', ' ').replace('Z', '').slice(0, 19);
}

async function api(path, { method = 'GET', body = null } = {}) {
  const init = { method, headers: {} };
  if (body !== null) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (err) {
    throw new Error('서버에 연결할 수 없습니다: ' + err.message);
  }
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    data = { ok: false, error: '응답을 해석할 수 없습니다 (HTTP ' + res.status + ')' };
  }
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || ('HTTP ' + res.status));
  }
  return data;
}

function setBanner(message, kind = 'info') {
  const el = $('banner');
  el.textContent = message;
  el.className = 'banner ' + kind;
  el.hidden = false;
  if (bannerTimer) clearTimeout(bannerTimer);
  if (kind !== 'error') {
    bannerTimer = setTimeout(() => { el.hidden = true; }, 10000);
  }
}

function statTile(label, valueHtml, sub = '', tone = '') {
  return '<div class="stat ' + esc(tone) + '">'
    + '<div class="stat-label">' + esc(label) + '</div>'
    + '<div class="stat-value">' + valueHtml + '</div>'
    + (sub ? '<div class="stat-sub">' + esc(sub) + '</div>' : '')
    + '</div>';
}

function setPill(id, text, cls) {
  const el = $(id);
  el.textContent = text;
  el.className = 'pill ' + (cls || '');
}

/* ------------------------------------------------------------------ buttons */
function applyButtonStates(snap) {
  const init = !!(snap && snap.initialized);
  const counts = (snap && snap.counts) || { total: 0, legacy: 0 };
  $('btn-scan').disabled = !init;
  $('btn-migrate-selected').disabled = !init || counts.legacy === 0;
  $('btn-migrate-all').disabled = !init || counts.legacy === 0;
  $('btn-select-top3').disabled = !init || counts.legacy === 0;
  $('btn-verify').disabled = !init || counts.total === 0;
  $('btn-tamper').disabled = !init || counts.total === 0;
  $('btn-add-record').disabled = !init;
  $('btn-reset').disabled = false;
}

async function withBusy(btn, fn) {
  if (btn) btn.disabled = true;
  try {
    await fn();
  } catch (err) {
    setBanner(err.message || String(err), 'error');
  } finally {
    if (state.snapshot) applyButtonStates(state.snapshot);
  }
}

/* ------------------------------------------------------------------ snapshot render */
function renderSnapshot(snap) {
  state.snapshot = snap;
  const init = !!snap.initialized;
  const counts = snap.counts || { total: 0, legacy: 0, migrated: 0, new_pqc: 0 };

  setPill('pill-init', init ? '초기화 완료' : '미초기화', init ? 'pill-ok' : 'pill-muted');
  setPill('pill-rows', '레코드 ' + (counts.total || 0) + '건', '');
  $('pill-rows').title = '레거시 ' + (counts.legacy || 0) + ' / PQC 전환 ' + (counts.migrated || 0) + ' / 신규 PQC ' + (counts.new_pqc || 0);

  if (!init) {
    setPill('pill-mixed', '단일 세대', 'pill-muted');
  } else if (counts.mixed) {
    setPill('pill-mixed', '전환 중 혼재 상태', 'pill-warn');
  } else if (counts.legacy > 0 && counts.migrated === 0 && counts.new_pqc === 0) {
    setPill('pill-mixed', '전체 레거시', 'pill-warn');
  } else if (counts.legacy === 0 && (counts.migrated + counts.new_pqc) > 0) {
    setPill('pill-mixed', 'PQC 단일 세대', 'pill-ok');
  } else {
    setPill('pill-mixed', '단일 세대', 'pill-muted');
  }

  const sealerName = (snap.sealer && snap.sealer.sealer) || '—';
  setPill('pill-sealer', 'Keystore: ' + sealerName, init ? 'pill-ok' : 'pill-muted');

  if (snap.audit) {
    if (snap.audit.chain_ok) {
      setPill('pill-chain', '감사 체인 정상 (' + snap.audit.entries + '건)', 'pill-ok');
    } else {
      setPill('pill-chain', '감사 체인 오류', 'pill-bad');
    }
  } else {
    setPill('pill-chain', '감사 체인 —', 'pill-muted');
  }

  // STEP 1 summary
  const s1 = $('step1-stats');
  if (!init) {
    s1.innerHTML = statTile('상태', '미초기화', 'STEP 1 버튼을 눌러 레거시 DB를 생성하세요', 'warn')
      + statTile('레거시 스킴', 'RSA-2048', 'OAEP-SHA256 + AES-256-GCM')
      + statTile('대상 레코드', '9건', '합성 보험·고객 fixture');
  } else {
    s1.innerHTML = statTile('레거시 레코드', esc(counts.legacy || 0) + '건', 'RSA-2048-OAEP + AES-256-GCM', counts.legacy > 0 ? 'warn' : 'ok')
      + statTile('PQC 전환 완료', esc(counts.migrated || 0) + '건', 'ML-KEM-768 (Mode A / B)', counts.migrated > 0 ? 'ok' : '')
      + statTile('신규 PQC 저장', esc(counts.new_pqc || 0) + '건', 'app_crypto 3세대 Dual-Read SDK', counts.new_pqc > 0 ? 'ok' : '')
      + statTile('키스토어 Sealer', esc(sealerName), '마스터 KEK 봉인 · 폐쇄망 로컬', 'ok')
      + statTile('저장 파일', 'demo.sqlite', 'keystore.json · audit.jsonl');
  }

  // STEP 3 key strip
  const keyStrip = $('key-strip');
  if (!snap.keys || snap.keys.length === 0) {
    keyStrip.innerHTML = '<span class="action-note">키스토어 초기화 후 키 버전이 표시됩니다.</span>';
  } else {
    keyStrip.innerHTML = snap.keys.map((k) => (
      '<div class="key-chip st-' + esc(k.status) + '">'
      + '<div class="kc-id">' + esc(k.key_id) + ' '
      + '<span class="kc-status">v' + esc(k.version) + ' · ' + esc(k.status) + '</span></div>'
      + '<div class="kc-meta">' + esc(k.suite) + (k.destroyed ? ' · destroyed' : '') + '</div>'
      + '</div>'
    )).join('');
  }

  renderCbom(snap);
  renderMigrationResult(snap.last_migration);
  renderVerifyResult(snap.last_verify);
  renderTamperResult(snap.last_tamper);
  applyButtonStates(snap);
}

function renderCbom(snap) {
  const statsEl = $('cbom-stats');
  const algosEl = $('cbom-algos');
  const priorityWrap = $('priority-wrap');
  const tbody = priorityWrap.querySelector('tbody');

  if (!snap.cbom) {
    statsEl.innerHTML = statTile('CBOM 스캔', '미실행', 'STEP 2 버튼을 눌러 레거시 암호자산을 스캔하세요', 'warn');
    algosEl.hidden = true;
    priorityWrap.hidden = true;
    tbody.innerHTML = '';
    return;
  }

  const c = snap.cbom;
  statsEl.innerHTML = statTile('스캔 파일', esc(c.files_scanned_count) + '개', '레거시 코드·설정·DB·인증서')
    + statTile('컴포넌트', esc(c.components_total) + '개', 'CycloneDX 1.6 CBOM')
    + statTile('출현', esc(c.occurrences_total) + '건', '탐지된 암호 사용 지점')
    + statTile('양자 취약 출현', esc(c.quantum_vulnerable_occurrences) + '건', 'RSA / ECDSA / 취약 TLS', 'danger')
    + statTile('고전 취약·폐기', esc(c.classically_weak_occurrences) + '건', 'SHA-1 / MD5 / AES-128-CBC', 'warn');

  algosEl.hidden = false;
  algosEl.innerHTML = (c.by_algorithm || []).map((a) => (
    '<span class="algo-chip' + (a.quantum_vulnerable ? ' qv' : '') + '">'
    + esc(a.algorithm) + ' <strong>×' + esc(a.occurrences) + '</strong>'
    + (a.quantum_vulnerable ? ' · 양자 취약' : ' · ' + esc(a.classical_status))
    + '</span>'
  )).join('');

  const p = snap.priority;
  if (!p || !p.units || p.units.length === 0) {
    priorityWrap.hidden = true;
    tbody.innerHTML = '';
    return;
  }
  priorityWrap.hidden = false;
  tbody.innerHTML = p.units.map((u) => {
    const tier = String(u.priority_tier || '').toLowerCase();
    const hndl = String(u.hndl_risk_label || '').toLowerCase();
    const genCls = u.db_generation === 'legacy' ? 'badge-legacy'
      : u.db_generation === 'migrated-pqc' ? 'badge-migrated'
      : u.db_generation === 'new-pqc' ? 'badge-new' : 'badge-mode';
    const mosca = u.mosca || {};
    return '<tr>'
      + '<td class="mono"><strong>' + esc(u.rank) + '</strong></td>'
      + '<td class="mono"><strong>' + esc(u.record_id) + '</strong></td>'
      + '<td>' + esc(u.data_class) + '</td>'
      + '<td><span class="badge badge-mode">Mode ' + esc(u.mode) + '</span></td>'
      + '<td>' + esc(u.retention_years) + '년</td>'
      + '<td>' + esc(u.sensitivity) + ' / ' + esc(u.exposure) + '</td>'
      + '<td class="mono"><strong>' + esc(Number(u.wspt_score).toFixed(2)) + '</strong><div class="subtext">w=' + esc(Number(u.risk_weight_w).toFixed(3)) + '</div></td>'
      + '<td><span class="badge badge-' + esc(tier) + '">' + esc(u.priority_tier) + '</span></td>'
      + '<td><span class="badge badge-' + esc(hndl) + '">' + esc(u.hndl_risk_label) + '</span>'
      + '<div class="subtext">' + (mosca.in_risk_zone ? 'HNDL 위험권 (X+Y>Z, margin ' + esc(mosca.margin_years) + '년)' : '위험권 밖') + '</div></td>'
      + '<td><span class="badge ' + genCls + '">' + esc(u.db_generation_label || '—') + '</span></td>'
      + '</tr>';
  }).join('');
}

function renderMigrationResult(m) {
  const el = $('migration-result');
  if (!m) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  el.className = 'result-box ' + (m.mixed_state ? 'warning' : 'success');
  const items = (m.results || []).map((r) => (
    '<li><span class="mono"><strong>' + esc(r.record_id) + '</strong></span> — Mode ' + esc(r.mode)
    + ' · ' + esc(r.suite) + ' · v' + esc(r.key_version)
    + (r.mode === 'A'
      ? (r.payload_unchanged ? ' · 본문 암호문 무변경 ✓' : ' · 본문 변경')
      : ' · 직접 암호 필드 재암호화')
    + ' · <span class="mono">SHA-256 ' + esc(shortHash(r.plaintext_sha256, 10)) + '</span></li>'
  )).join('');
  const ca = m.counts_after || {};
  el.innerHTML = '<div class="result-title">최근 전환 완료: ' + esc(m.count) + '건 (Mode A ' + esc(m.mode_a) + ' / Mode B ' + esc(m.mode_b) + ')'
    + (m.mixed_state ? ' — 전환 중 혼재 상태' : ' — 전체 PQC 전환 완료') + '</div>'
    + '<ul>' + items + '</ul>'
    + '<div class="result-meta">DB 상태: 레거시 ' + esc(ca.legacy ?? '—') + '건 / PQC 전환 ' + esc(ca.migrated ?? '—') + '건 / 신규 PQC ' + esc(ca.new_pqc ?? '—')
    + '건 · ' + esc(fmtTs(m.completed_at)) + ' UTC</div>';
}

function renderVerifyResult(v) {
  const el = $('verify-result');
  if (!v) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  const ok = !!v.all_match;
  el.className = 'result-box ' + (ok ? 'success' : 'danger');
  const rows = (v.results || []).map((r) => (
    '<li><span class="mono">' + esc(r.record_id) + '</span> (' + esc(r.generation_label) + ') — '
    + (r.sha256_match ? '일치 ✓' : '불일치 ✗' + (r.error ? ' · ' + esc(r.error) : '')) + '</li>'
  )).join('');
  el.innerHTML = '<div class="result-title">SHA-256 원문 일치 ' + esc(v.matched) + '/' + esc(v.total)
    + ' (' + (Number(v.match_rate) * 100).toFixed(1) + '%) — ' + (ok ? '무결성 검증 통과' : '불일치 발견') + '</div>'
    + '<ul>' + rows + '</ul>'
    + '<div class="result-meta">검증 시각: ' + esc(fmtTs(v.verified_at)) + ' UTC · Dual-Read 복호화 후 원문 SHA-256과 저장 해시를 대조했습니다.</div>';
}

function renderTamperResult(t) {
  const el = $('tamper-result');
  if (!t) {
    el.hidden = true;
    return;
  }
  el.hidden = false;
  el.className = 'result-box ' + (t.blocked ? 'danger' : 'warning');
  el.innerHTML = '<div class="result-title">'
    + (t.blocked ? '1바이트 변조 탐지·차단됨 — ' : '변조가 차단되지 않았습니다 — ')
    + esc(t.record_id) + '</div>'
    + '<div class="result-grid">'
    + '<div><span>세대 / Mode</span>' + esc(t.generation_label) + ' · Mode ' + esc(t.mode) + '</div>'
    + '<div><span>변조 필드</span><code>' + esc(t.field) + '</code></div>'
    + '<div><span>변조</span>1바이트 · 1비트 (XOR 0x01)</div>'
    + '<div><span>차단 오류</span>' + esc(t.error || '—') + '</div>'
    + '<div><span>원본 암호문 SHA-256</span><code>' + esc(shortHash(t.original_ciphertext_sha256, 20)) + '…</code></div>'
    + '<div><span>변조 암호문 SHA-256</span><code>' + esc(shortHash(t.tampered_ciphertext_sha256, 20)) + '…</code></div>'
    + '<div><span>DB 복원</span>' + (t.restored ? '원본 복원 완료' : '변조 상태 유지') + '</div>'
    + '<div><span>감사 로그</span><code>' + esc(t.audit_event) + '</code> (seq ' + esc(t.audit_seq) + ')</div>'
    + '</div>'
    + '<div class="result-meta">복호화 단계에서 즉시 차단되었고 해시 체인 감사 로그에 기록되었습니다. · ' + esc(fmtTs(t.tested_at)) + ' UTC</div>';
}

/* ------------------------------------------------------------------ records */
function renderDualStats(data) {
  const el = $('dual-stats');
  if (!data || !data.records) {
    el.innerHTML = statTile('Dual-Read', '대기', '초기화 후 조회 가능');
    return;
  }
  const c = data.counts || {};
  const total = c.total || 0;
  const okCount = data.records.filter((r) => r.decrypt_ok && r.sha256_matches).length;
  el.innerHTML = statTile('전체 레코드', esc(total) + '건', '')
    + statTile('레거시 RSA', esc(c.legacy || 0) + '건', 'RSA-2048 봉투', (c.legacy > 0) ? 'warn' : '')
    + statTile('PQC 전환', esc(c.migrated || 0) + '건', 'ML-KEM-768', (c.migrated > 0) ? 'ok' : '')
    + statTile('신규 PQC', esc(c.new_pqc || 0) + '건', '웹 폼 저장', (c.new_pqc > 0) ? 'ok' : '')
    + statTile('Dual-Read 상태', esc(okCount) + '/' + esc(total) + ' 정상', c.mixed ? '혼재 상태 — 모두 정상 복호화' : '단일 세대 조회', (okCount === total && total > 0) ? 'ok' : (total ? 'danger' : ''));
}

function renderTamperOptions() {
  const select = $('tamper-select');
  const prev = select.value;
  if (!state.records.length) {
    select.innerHTML = '<option value="">레코드 없음</option>';
    return;
  }
  select.innerHTML = state.records.map((r) => (
    '<option value="' + esc(r.record_id) + '">' + esc(r.record_id) + ' · ' + esc(r.generation_label) + '</option>'
  )).join('');
  if (prev && state.records.some((r) => r.record_id === prev)) select.value = prev;
}

function renderRecords(data) {
  state.records = data.records || [];
  const tbody = $('records-tbody');
  if (!state.records.length) {
    tbody.innerHTML = '';
    $('records-empty').hidden = false;
    renderDualStats(null);
    renderTamperOptions();
    return;
  }
  $('records-empty').hidden = true;
  tbody.innerHTML = state.records.map((rec) => {
    const selectable = rec.generation === 'legacy';
    const genCls = rec.generation === 'legacy' ? 'badge-legacy'
      : rec.generation === 'migrated-pqc' ? 'badge-migrated' : 'badge-new';
    let decryptHtml;
    if (rec.decrypt_ok) {
      decryptHtml = '<span class="badge badge-mode">' + esc(rec.decrypt_path) + '</span>'
        + (rec.mode_a_payload_unchanged ? ' <span class="badge badge-migrated">본문 무변경 ✓</span>' : '')
        + '<div class="preview">' + esc(rec.plaintext_preview) + '</div>';
    } else {
      decryptHtml = '<span class="badge badge-p1">복호화 차단</span>'
        + '<div class="subtext">' + esc(rec.error) + '</div>';
    }
    const statusHtml = rec.decrypt_ok
      ? (rec.sha256_matches
        ? '<span class="badge badge-migrated">정상 · SHA-256 일치</span>'
        : '<span class="badge badge-p1">해시 불일치</span>')
      : '<span class="badge badge-p1">차단됨</span>';
    const hash = rec.plaintext_sha256 || rec.stored_payload_sha256 || '';
    return '<tr>'
      + '<td class="check-cell">' + (selectable
        ? '<input type="checkbox" class="row-check" data-id="' + esc(rec.record_id) + '" aria-label="' + esc(rec.record_id) + ' 선택">'
        : '<span class="subtext">—</span>') + '</td>'
      + '<td><div class="mono"><strong>' + esc(rec.record_id) + '</strong></div>'
      + '<div class="subtext">' + esc(rec.customer_label) + '</div></td>'
      + '<td>' + esc(rec.data_class) + '<div class="subtext">' + esc(rec.field_name) + '</div></td>'
      + '<td><span class="badge badge-mode">Mode ' + esc(rec.mode) + '</span></td>'
      + '<td><span class="badge ' + genCls + '">' + esc(rec.generation_label) + '</span>'
      + '<div class="subtext">' + esc(rec.suite) + '</div></td>'
      + '<td class="mono">' + esc(rec.key_id || '—') + '<div class="subtext">v' + esc(rec.key_version ?? '—') + '</div></td>'
      + '<td>' + decryptHtml + '</td>'
      + '<td class="mono" title="' + esc(hash) + '">' + esc(shortHash(hash)) + '<div class="subtext">' + esc(rec.plaintext_bytes ?? '—') + ' B</div></td>'
      + '<td>' + statusHtml + '</td>'
      + '</tr>';
  }).join('');
  $('check-all').checked = false;
  renderDualStats(data);
  renderTamperOptions();
}

function renderNewRecordResult(res) {
  const el = $('new-record-result');
  el.hidden = false;
  el.className = 'result-box success';
  const env = res.envelope || {};
  const rec = res.record || {};
  el.innerHTML = '<div class="result-title">신규 고객 레코드 저장 완료 — ' + esc(rec.record_id) + '</div>'
    + '<div class="result-grid">'
    + '<div><span>세대</span>' + esc(rec.generation_label) + '</div>'
    + '<div><span>알고리즘 스위트</span>' + esc(env.suite) + '</div>'
    + '<div><span>키</span>' + esc(env.key_id) + ' v' + esc(env.key_version) + '</div>'
    + '<div><span>래핑 DEK 크기</span>' + esc(env.wrapped_dek_bytes) + ' B</div>'
    + '<div><span>Envelope ID</span><code>' + esc(env.envelope_id) + '</code></div>'
    + '<div><span>Dual-Read 경로</span>' + esc(env.decrypt_path) + '</div>'
    + '<div><span>원문 SHA-256</span><code>' + esc(shortHash(rec.plaintext_sha256, 20)) + '…</code></div>'
    + '<div><span>왕복 검증</span>' + (env.roundtrip_verified ? '암호화 → 복호화 일치 ✓' : '실패') + '</div>'
    + '</div>'
    + '<div class="result-meta">저장 즉시 ML-KEM-768 봉투로 암호화되었고 Dual-Read SDK가 같은 요청에서 복호화를 확인했습니다.</div>';
  el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ------------------------------------------------------------------ audit */
function auditTone(event) {
  if (/TAMPER|UNDETECTED/.test(event)) return 'ev-danger';
  if (/MIGRATION|NEW_RECORD|INTEGRITY|DEMO_INITIALIZED|CBOM|PRIORITY/.test(event)) return 'ev-good';
  if (/KEY/.test(event)) return 'ev-info';
  return 'ev-neutral';
}

function renderAudit(data) {
  state.audit = data;
  const tbody = $('audit-tbody');
  const pill = $('audit-chain-pill');
  if (!data || !data.initialized) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-hint">초기화 후 감사 로그가 표시됩니다.</td></tr>';
    pill.textContent = '체인 —';
    pill.className = 'pill pill-muted';
    return;
  }
  if (data.chain_ok) {
    pill.textContent = '해시 체인 정상 · 총 ' + data.total + '건';
    pill.className = 'pill pill-ok';
  } else {
    pill.textContent = '해시 체인 오류: ' + data.chain_message;
    pill.className = 'pill pill-bad';
  }
  const entries = data.entries || [];
  if (!entries.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-hint">감사 로그 이벤트가 없습니다.</td></tr>';
    return;
  }
  tbody.innerHTML = entries.map((e) => {
    const detail = Object.entries(e.fields || {}).map(([k, v]) => {
      const text = typeof v === 'string' ? v : JSON.stringify(v);
      return k + '=' + text;
    }).join(' · ');
    const clipped = detail.length > 320 ? detail.slice(0, 320) + '…' : detail;
    return '<tr>'
      + '<td class="mono">' + esc(e.seq) + '</td>'
      + '<td class="mono">' + esc(fmtTs(e.ts)) + '</td>'
      + '<td><span class="badge ' + auditTone(e.event || '') + '">' + esc(e.event) + '</span></td>'
      + '<td class="audit-detail">' + esc(clipped) + '</td>'
      + '<td class="mono" title="' + esc(e.hash || '') + '">' + esc(shortHash(e.hash)) + '</td>'
      + '</tr>';
  }).join('');
}

/* ------------------------------------------------------------------ refresh */
async function refreshAll() {
  const snap = await api('/api/state');
  renderSnapshot(snap);
  if (snap.initialized) {
    const data = await api('/api/records');
    renderRecords(data);
  } else {
    state.records = [];
    $('records-tbody').innerHTML = '';
    $('records-empty').hidden = false;
    $('records-empty').textContent = '아직 초기화되지 않았습니다. STEP 1에서 레거시 DB를 초기화하세요.';
    renderDualStats(null);
    renderTamperOptions();
  }
  const audit = await api('/api/audit?limit=40');
  renderAudit(audit);
}

/* ------------------------------------------------------------------ events */
function bindEvents() {
  $('btn-reset').addEventListener('click', async () => {
    if (state.snapshot && state.snapshot.initialized) {
      if (!window.confirm('기존 데모 DB와 키스토어를 지우고 레거시 상태로 다시 초기화할까요?')) return;
    }
    await withBusy($('btn-reset'), async () => {
      await api('/api/reset', { method: 'POST', body: {} });
      $('new-record-result').hidden = true;
      setBanner('1단계 완료: RSA-2048/AES-256-GCM 레거시 레코드 9건과 봉인 키스토어를 생성했습니다.', 'success');
      await refreshAll();
    });
  });

  $('btn-scan').addEventListener('click', async () => {
    await withBusy($('btn-scan'), async () => {
      const res = await api('/api/scan', { method: 'POST', body: {} });
      const c = res.state.cbom || {};
      const p = res.state.priority || {};
      setBanner('2단계 완료: CBOM ' + c.components_total + '컴포넌트 / ' + c.occurrences_total
        + '출현 (양자 취약 ' + c.quantum_vulnerable_occurrences + ') · 우선순위 ' + p.unit_count + '건', 'success');
      await refreshAll();
    });
  });

  $('check-all').addEventListener('change', (ev) => {
    document.querySelectorAll('.row-check').forEach((cb) => { cb.checked = ev.target.checked; });
  });

  $('btn-select-top3').addEventListener('click', () => {
    const snap = state.snapshot;
    let ids = [];
    if (snap && snap.priority && snap.priority.units) {
      ids = snap.priority.units.filter((u) => u.db_generation === 'legacy').map((u) => u.record_id);
    }
    if (!ids.length) {
      ids = state.records.filter((r) => r.generation === 'legacy').map((r) => r.record_id);
    }
    ids = ids.slice(0, 3);
    if (!ids.length) {
      setBanner('선택할 레거시 레코드가 없습니다.', 'warning');
      return;
    }
    document.querySelectorAll('.row-check').forEach((cb) => { cb.checked = ids.includes(cb.dataset.id); });
    const all = [...document.querySelectorAll('.row-check')];
    $('check-all').checked = all.length > 0 && all.every((cb) => cb.checked);
    setBanner('우선순위 상위 ' + ids.length + '건을 선택했습니다: ' + ids.join(', '), 'info');
  });

  $('btn-migrate-selected').addEventListener('click', async () => {
    const ids = [...document.querySelectorAll('.row-check:checked')].map((cb) => cb.dataset.id);
    if (!ids.length) {
      setBanner('전환할 레거시 레코드를 먼저 선택하세요.', 'warning');
      return;
    }
    await withBusy($('btn-migrate-selected'), async () => {
      const res = await api('/api/migrate', { method: 'POST', body: { record_ids: ids } });
      if (!res.count) {
        setBanner(res.message || '전환할 레거시 레코드가 없습니다.', 'warning');
      } else {
        const a = res.migrated.filter((r) => r.mode === 'A').length;
        const b = res.migrated.filter((r) => r.mode === 'B').length;
        setBanner('3단계 완료: 선택 ' + res.count + '건 PQC 전환 (Mode A ' + a + ' / Mode B ' + b + ')'
          + (res.mixed_state ? ' — 전환 중 혼재 상태' : ' — 전체 PQC 전환 완료'), 'success');
      }
      await refreshAll();
    });
  });

  $('btn-migrate-all').addEventListener('click', async () => {
    if (!window.confirm('레거시 레코드 전체를 ML-KEM-768로 전환할까요?')) return;
    await withBusy($('btn-migrate-all'), async () => {
      const res = await api('/api/migrate', { method: 'POST', body: { all: true } });
      if (!res.count) {
        setBanner(res.message || '전환할 레거시 레코드가 없습니다.', 'warning');
      } else {
        const a = res.migrated.filter((r) => r.mode === 'A').length;
        const b = res.migrated.filter((r) => r.mode === 'B').length;
        setBanner('3단계 완료: 전체 ' + res.count + '건 PQC 전환 (Mode A ' + a + ' / Mode B ' + b + ')', 'success');
      }
      await refreshAll();
    });
  });

  $('new-record-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!state.snapshot || !state.snapshot.initialized) {
      setBanner('먼저 STEP 1에서 레거시 DB를 초기화하세요.', 'warning');
      return;
    }
    const payload = {
      name: $('new-name').value.trim(),
      product: $('new-product').value.trim(),
      amount: $('new-amount').value,
      memo: $('new-memo').value.trim(),
    };
    if (!payload.name || !payload.product) {
      setBanner('고객명과 상품명을 입력하세요.', 'warning');
      return;
    }
    await withBusy($('btn-add-record'), async () => {
      const res = await api('/api/records', { method: 'POST', body: payload });
      renderNewRecordResult(res);
      setBanner('4단계: 신규 고객 레코드 ' + res.record.record_id + ' 가 ML-KEM-768 봉투로 즉시 암호화 저장·조회되었습니다.', 'success');
      $('new-record-form').reset();
      await refreshAll();
    });
  });

  $('btn-verify').addEventListener('click', async () => {
    await withBusy($('btn-verify'), async () => {
      const res = await api('/api/verify/integrity', { method: 'POST', body: {} });
      if (res.all_match) {
        setBanner('5단계: SHA-256 원문 일치 ' + res.matched + '/' + res.total + ' — 무결성 검증 통과', 'success');
      } else {
        setBanner('5단계: 무결성 불일치 ' + res.mismatched + '건 발견!', 'error');
      }
      await refreshAll();
    });
  });

  $('btn-tamper').addEventListener('click', async () => {
    const recordId = $('tamper-select').value;
    if (!recordId) {
      setBanner('변조 테스트할 레코드를 선택하세요.', 'warning');
      return;
    }
    await withBusy($('btn-tamper'), async () => {
      const res = await api('/api/tamper-test', { method: 'POST', body: { record_id: recordId } });
      if (res.blocked) {
        setBanner('5단계: ' + recordId + ' 1바이트 변조 탐지·차단 — ' + res.error, 'warning');
      } else {
        setBanner('경고: ' + recordId + ' 변조가 차단되지 않았습니다!', 'error');
      }
      await refreshAll();
    });
  });

  $('btn-refresh').addEventListener('click', async () => {
    await withBusy($('btn-refresh'), async () => {
      await refreshAll();
      setBanner('최신 DB·키스토어·감사 상태를 불러왔습니다.', 'info');
    });
  });

  $('btn-audit-refresh').addEventListener('click', async () => {
    await withBusy($('btn-audit-refresh'), async () => {
      const audit = await api('/api/audit?limit=40');
      renderAudit(audit);
    });
  });
}

document.addEventListener('DOMContentLoaded', () => {
  bindEvents();
  refreshAll().catch((err) => setBanner(err.message || String(err), 'error'));
});
