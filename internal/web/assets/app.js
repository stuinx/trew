const buttons = [...document.querySelectorAll('[data-tab]')];
const result = document.querySelector('#result');
const data = document.querySelector('#data');
const system = document.querySelector('#system');
const dnsLog = document.querySelector('#dns-log');
const dnsRows = document.querySelector('#dns-rows');
const dnsCounts = document.querySelector('#dns-counts');
let active;
let request = 0;

async function refresh() {
    if (active === 'system') return;
    const current = ++request;
    try {
        const response = await fetch('/api/' + active);
        if (!response.ok) throw new Error('Data unavailable');
        const payload = await response.json();
        if (request !== current) return;
        if (active === 'dns') {
            result.textContent = '';
            dnsLog.hidden = false;
            dnsCounts.textContent = `${payload.total} queries · ${payload.forwarded} forwarded · ${payload.blocked} blocked`;
            const rows = (payload.recent || []).slice().reverse().map(query => {
                const row = document.createElement('tr');
                for (const value of [
                    new Date(query.timestamp).toLocaleTimeString(), query.client_ip,
                    query.domain, query.qtype, query.action, `${(query.duration_ns / 1e6).toFixed(1)} ms`
                ]) row.insertCell().textContent = value;
                return row;
            });
            dnsRows.replaceChildren(...rows);
        } else {
            result.textContent = JSON.stringify(payload, null, 2);
        }
    } catch (error) {
        if (request === current) {
            dnsLog.hidden = true;
            result.textContent = error.message;
        }
    }
}

function select(button) {
    request++;
    active = button.dataset.tab;
    data.hidden = active === 'system';
    system.hidden = !data.hidden;
    document.querySelector('#heading').textContent = button.textContent;
    result.textContent = '';
    dnsLog.hidden = true;
    for (const item of buttons) item.setAttribute('aria-pressed', String(item === button));
    refresh();
}

for (const button of buttons) button.addEventListener('click', () => select(button));
select(buttons[0]);
setInterval(() => { if (active === 'dns' && !document.hidden) refresh(); }, 2000);

document.querySelector('#update').addEventListener('click', async event => {
    if (!window.confirm('Install the configured release update?')) return;
    const status = document.querySelector('#update-status');
    const button = event.currentTarget;
    button.disabled = true;
    status.textContent = 'Updating…';
    try {
        const response = await fetch('/api/update', {method: 'POST', headers: {'X-Trew-Action': 'update'}});
        status.textContent = response.ok ? 'Update completed.' : await response.text();
    } catch (error) {
        status.textContent = error.message;
    } finally {
        button.disabled = false;
    }
});
