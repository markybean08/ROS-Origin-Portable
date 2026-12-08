package licensesvc

const pageStyle = `<style>
body{font-family:Segoe UI,system-ui,sans-serif;background:#121418;color:#f1f4f8;margin:0 auto;max-width:1080px;padding:28px 20px 60px}
a{color:#c4f477}h1{font-size:24px;margin:0}h2{font-size:17px;margin:26px 0 10px}
input,button,select{font:inherit;padding:9px 11px;border-radius:8px;border:1px solid #333a45;background:#1b1f26;color:#f1f4f8}
button{background:#c4f477;color:#121418;border:0;font-weight:700;cursor:pointer}
button.ghost{background:#262c36;color:#f1f4f8;border:1px solid #333a45;font-weight:600}
button.danger{background:#e5484d;color:#fff}
label{font-size:12px;color:#a4adba;display:block;margin:10px 0 4px}
.card,.kpi{background:#1b1f26;border:1px solid #262c36;border-radius:12px;padding:16px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:18px 0}
.kpi b{font-size:22px;display:block}.kpi span{font-size:12px;color:#a4adba}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:9px 8px;border-bottom:1px solid #262c36;text-align:left;vertical-align:top}
.mono{font-family:Consolas,monospace;font-size:12px;white-space:nowrap}
.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:11px;font-weight:700}
.pill.ok{background:#1d3a24;color:#7ee2a0}.pill.bad{background:#3d1d20;color:#ff9d9d}.pill.warn{background:#3a3220;color:#ffd479}
.pillbtn{cursor:pointer;background:#262c36;color:#f1f4f8}.pillbtn.on{background:#c4f477;color:#121418}
.muted{color:#a4adba;font-size:12px}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
.grow{flex:1;min-width:140px}.narrow{width:7.5rem;flex:0 0 7.5rem}.narrow input,.qty input{width:100%;box-sizing:border-box}
.qty{width:5rem;flex:0 0 5rem}.actions button{margin:0 4px 4px 0;padding:6px 9px;font-size:12px}
dialog{background:#1b1f26;color:#f1f4f8;border:1px solid #333a45;border-radius:12px;max-width:420px;width:90%}
</style>`

func loginHTML(configured bool) string {
	body := `<p class="muted">Sign in with the admin Google account to create location keys, see active shops, and manage licenses.</p>
<p><a href="/admin/oauth/start"><button>Continue with Google</button></a></p>`
	if !configured {
		body = `<p class="muted">Google sign-in is not configured yet. On the server, set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and ADMIN_ALLOWED_EMAILS (or ADMIN_EMAIL) in /etc/rosorigin/licensed.env, then restart the rosorigin-licensed service. The API still accepts the ADMIN_TOKEN bearer token meanwhile.</p>`
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ROS Origin Portable licenses</title>` + pageStyle + `
</head><body><h1>ROS Origin Portable licenses</h1>` + body + `</body></html>`
}

func dashboardHTML(email string) string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ROS Origin Portable licenses</title>` + pageStyle + `
</head><body>
<div class="row" style="align-items:center;justify-content:space-between">
  <h1>ROS Origin Portable licenses</h1>
  <form method="post" action="/admin/signout" style="display:flex;gap:10px;align-items:center">
    <span class="muted">` + email + `</span><button class="ghost" type="submit">Sign out</button>
  </form>
</div>

<div class="kpis" id="kpis"></div>

<div class="card">
<h2 style="margin-top:0">Create a location key</h2>
<p class="muted">One key activates up to 50 PCs on the same local network/router. Give it to the buyer or shop—activating one PC automatically unlocks the rest of their LAN.</p>
<form id="createKeys" method="post" action="/admin/keys" enctype="application/x-www-form-urlencoded">
<div class="row">
  <div class="grow"><label for="shopName">Shop / Reseller Name</label><input id="shopName" name="label" required maxlength="80" style="width:100%;box-sizing:border-box"></div>
  <div class="narrow"><label>Donation / Amount Paid (₱)</label><input name="amountPaid" type="number" min="0" step="0.01" value="0"></div>
  <div class="grow"><label>Payment Reference / Note</label><input name="paymentNote" maxlength="120" placeholder="GCash ref or sender name" style="width:100%;box-sizing:border-box"></div>
  <div class="qty"><label for="quantity">Quantity</label><input id="quantity" name="quantity" type="number" required min="1" max="50" step="1" value="1"></div>
  <button id="generate" type="submit">Generate keys</button>
</div>
</form>
<p id="createStatus" role="status"></p>
<div id="batchResult" hidden><label for="issuedKeys">Generated keys</label>
<textarea id="issuedKeys" readonly spellcheck="false" rows="6" style="width:100%;box-sizing:border-box;font-family:monospace"></textarea>
<button type="button" id="copyAll">Copy All Keys</button></div>
</div>

<h2>Issued Licenses</h2>
<div class="row" style="align-items:center">
  <input id="q" class="grow" placeholder="Search by shop name, key, or note">
  <span>
    <button class="pillbtn pill on" data-filter="all">All</button>
    <button class="pillbtn pill" data-filter="active">Active</button>
    <button class="pillbtn pill" data-filter="revoked">Revoked / Refunded</button>
  </span>
  <a href="/api/admin/licenses.csv"><button class="ghost" type="button">Export CSV</button></a>
</div>
<div class="card" style="margin-top:10px;padding:4px 10px">
<table>
<thead><tr><th>Shop</th><th>License Key</th><th>Donation Paid</th><th>Usage</th><th>Status</th><th>Actions</th></tr></thead>
<tbody id="rows"><tr><td colspan="6" class="muted">Loading…</td></tr></tbody>
</table>
</div>

<dialog id="revokeDialog">
<form method="dialog">
<h2 style="margin-top:0">Revoke license</h2>
<p class="muted" id="revokeFor"></p>
<label>Reason (optional)</label>
<input id="revokeReason" placeholder="Customer refund" style="width:100%">
<label style="display:flex;gap:8px;align-items:center;margin-top:14px"><input type="checkbox" id="revokeRefunded" style="width:auto"> Mark donation as refunded</label>
<div class="row" style="margin-top:18px;justify-content:flex-end">
<button class="ghost" value="cancel" formnovalidate>Cancel</button>
<button class="danger" id="revokeConfirm" value="ok">Revoke</button>
</div>
</form>
</dialog>

<script>
var allKeys = [], filterMode = 'all', revokeTarget = null;
function peso(n){ return '₱' + Number(n || 0).toLocaleString(undefined,{minimumFractionDigits:2, maximumFractionDigits:2}); }
function rel(ts){
  if(!ts) return 'never';
  var s = Math.floor(Date.now()/1000) - ts;
  if(s < 3600) return Math.max(1, Math.floor(s/60)) + 'm ago';
  if(s < 86400) return Math.floor(s/3600) + 'h ago';
  return Math.floor(s/86400) + 'd ago';
}
function esc(t){ return String(t == null ? '' : t).replace(/[&<>"]/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]; }); }
function copyText(t, btn){
  function done(){ if(btn){ var o = btn.textContent; btn.textContent = 'Copied'; setTimeout(function(){ btn.textContent = o; }, 1200); } }
  if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(t).then(done, done); }
  else { var ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch(e){} ta.remove(); done(); }
}
const createForm=document.getElementById('createKeys');
const batchResult=document.getElementById('batchResult');
const issuedKeys=document.getElementById('issuedKeys');
const createStatus=document.getElementById('createStatus');
createForm.addEventListener('submit',async function(ev){
  ev.preventDefault();
  const button=document.getElementById('generate');
  if(button.disabled)return;
  button.disabled=true;
  createStatus.textContent='Generating keys…';
  try {
    const fields=new FormData(createForm);
    const response=await fetch(createForm.action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
      label:fields.get('label'),amountPaid:Number(fields.get('amountPaid')),paymentNote:fields.get('paymentNote'),quantity:Number(fields.get('quantity'))
    })});
    if(!response.ok)throw Error((await response.text()).trim());
    const result=await response.json();
    issuedKeys.value=result.keys.join('\n');
    batchResult.hidden=false;
    createStatus.textContent=result.keys.length===1?'1 key issued.':result.keys.length+' keys issued.';
    load();
  }catch(err){createStatus.textContent=err.message||'Could not confirm key creation. Check Issued Licenses before retrying.'}
  finally{button.disabled=false}
});
document.getElementById('copyAll').addEventListener('click',async function(){
  try{
    if(navigator.clipboard){await navigator.clipboard.writeText(issuedKeys.value)}
    else{issuedKeys.select();if(!document.execCommand('copy'))throw Error()}
    createStatus.textContent='All keys copied.';
  }catch{issuedKeys.select();createStatus.textContent='Keys selected. Press Ctrl+C to copy.'}
});
function guide(k){ return k.key + '\nTo activate: open the ROS Origin Portable launcher, choose License Activation, and paste this key on one PC. Other PCs on the same LAN activate on launch.'; }
function kpi(label, value){ return '<div class="kpi"><b>' + value + '</b><span>' + label + '</span></div>'; }
function load(){
  fetch('/api/admin/stats').then(function(r){ return r.json(); }).then(function(st){
    document.getElementById('kpis').innerHTML =
      kpi('Active Shops (7d)', st.activeShops7d) + kpi('Active PCs (7d)', st.activePcs7d) +
      kpi('Online Today (24h)', st.onlineToday) + kpi('Active 5-Day Trials', st.activeTrials) +
      kpi('Expired Apps', st.expiredApps) + kpi('Net Sales / Donations', peso(st.netSales)) +
      kpi('Paid Licenses', st.paidLicenses) + kpi('Average Donation', peso(st.averageDonation));
  });
  fetch('/api/admin/licenses').then(function(r){ return r.json(); }).then(function(keys){ allKeys = keys || []; render(); });
}
function render(){
  var q = document.getElementById('q').value.toLowerCase();
  var rows = allKeys.filter(function(k){
    if(filterMode === 'active' && k.status !== 'active') return false;
    if(filterMode === 'revoked' && k.status !== 'revoked') return false;
    var hay = (k.label + ' ' + k.key + ' ' + (k.paymentNote || '')).toLowerCase();
    return hay.indexOf(q) >= 0;
  });
  if(!rows.length){ document.getElementById('rows').innerHTML = '<tr><td colspan="6" class="muted">No licenses match.</td></tr>'; return; }
  document.getElementById('rows').innerHTML = rows.map(function(k, i){
    var status = k.status === 'revoked'
      ? '<span class="pill bad" title="' + esc(k.revokedReason || '') + '">Revoked</span>'
      : '<span class="pill ok">Active</span>';
    var paid = peso(k.amountPaid) + (k.refunded ? ' <span class="pill warn">Refunded</span>' : '');
    var note = k.paymentNote ? '<div class="muted">' + esc(k.paymentNote) + '</div>' : '';
    var usage = k.activePcs + ' PC(s) · ' + rel(k.lastSeen) + (k.lastIp ? '<div class="muted">' + esc(k.lastIp) + '</div>' : '');
    var actions = k.status === 'revoked'
      ? '<button class="ghost" data-act="restore" data-key="' + esc(k.key) + '">Restore</button>'
      : '<button class="danger" data-act="revoke" data-key="' + esc(k.key) + '">Revoke / Refund</button>';
    actions += '<button class="ghost" data-act="reset" data-key="' + esc(k.key) + '">Reset Router</button>' +
      '<button class="ghost" data-act="copy" data-key="' + esc(k.key) + '">Copy Key</button>' +
      '<button class="ghost" data-act="guide" data-key="' + esc(k.key) + '">Copy Key + Guide</button>';
    return '<tr><td>' + esc(k.label) + note + '</td><td class="mono">' + esc(k.key) + '</td><td>' + paid +
      '</td><td>' + usage + '</td><td>' + status + '</td><td class="actions">' + actions + '</td></tr>';
  }).join('');
}
document.getElementById('q').addEventListener('input', render);
Array.prototype.forEach.call(document.querySelectorAll('[data-filter]'), function(b){
  b.addEventListener('click', function(){
    filterMode = b.getAttribute('data-filter');
    Array.prototype.forEach.call(document.querySelectorAll('[data-filter]'), function(x){ x.classList.toggle('on', x === b); });
    render();
  });
});
document.getElementById('rows').addEventListener('click', function(ev){
  var b = ev.target.closest('button'); if(!b) return;
  var k = null;
  for(var j = 0; j < allKeys.length; j++){ if(allKeys[j].key === b.getAttribute('data-key')) k = allKeys[j]; }
  if(!k) return;
  var act = b.getAttribute('data-act');
  if(act === 'copy') copyText(k.key, b);
  else if(act === 'guide') copyText(guide(k), b);
  else if(act === 'restore') post('/api/admin/licenses/' + encodeURIComponent(k.key) + '/restore');
  else if(act === 'reset'){ if(confirm('Unbind all PCs from ' + k.label + '? Enter the key on one PC to bind the new router.')) post('/api/admin/licenses/' + encodeURIComponent(k.key) + '/reset-router'); }
  else if(act === 'revoke'){
    revokeTarget = k;
    document.getElementById('revokeFor').textContent = k.label + ' · ' + k.key;
    document.getElementById('revokeReason').value = '';
    document.getElementById('revokeRefunded').checked = false;
    document.getElementById('revokeDialog').showModal();
  }
});
document.getElementById('revokeConfirm').addEventListener('click', function(){
  if(!revokeTarget) return;
  post('/api/admin/licenses/' + encodeURIComponent(revokeTarget.key) + '/revoke', {
    reason: document.getElementById('revokeReason').value,
    refunded: document.getElementById('revokeRefunded').checked
  });
});
function post(path, body){
  fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body: body ? JSON.stringify(body) : undefined})
    .then(function(){ load(); });
}
load();
</script>
</body></html>`
}
