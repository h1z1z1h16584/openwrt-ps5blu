'use strict';

'require view';
'require rpc';
'require uci';
'require ui';
'require poll';
'require request';

const CONFIG = 'ps5blu';
const SECTION = 'main';
const PAYLOAD_DIR = '/etc/ps5-blu-point/payloads';
const PROJECT_URL = 'https://github.com/h1z1z1h16584/openwrt-ps5blu';
const PLUGIN_RELEASES_URL = PROJECT_URL + '/releases';
const PS5BLU_URL = 'https://github.com/Gl0ttis/ps5-blu-point';
const ELFLDR_URL = 'https://github.com/ps5-payload-dev/elfldr';
const PLDMGR_URL = 'https://github.com/itsPLK/ps5-payload-manager';
const PLDMGR_VERSION = '0.5.2';

const callStatus = rpc.declare({
	object: 'luci.ps5blu',
	method: 'status',
	reject: true
});

const callStart = rpc.declare({
	object: 'luci.ps5blu',
	method: 'start',
	reject: true
});

const callStop = rpc.declare({
	object: 'luci.ps5blu',
	method: 'stop',
	reject: true
});

const callPayloads = rpc.declare({
	object: 'luci.ps5blu',
	method: 'payloads',
	reject: true
});

const callFirmwares = rpc.declare({
	object: 'luci.ps5blu',
	method: 'firmwares',
	reject: true
});

const callInterfaces = rpc.declare({
	object: 'luci.ps5blu',
	method: 'interfaces',
	reject: true
});

const callDeletePayload = rpc.declare({
	object: 'luci.ps5blu',
	method: 'delete_payload',
	params: ['name'],
	reject: true
});

const callPayloadNow = rpc.declare({
	object: 'luci.ps5blu',
	method: 'payload_now',
	reject: true
});

const callPldmgrUpdate = rpc.declare({
	object: 'luci.ps5blu',
	method: 'pldmgr_update',
	params: ['force'],
	reject: true
});

const callUpstreamUpdate = rpc.declare({
	object: 'luci.ps5blu',
	method: 'upstream_update',
	params: ['force'],
	reject: true
});

const callPluginUpdate = rpc.declare({
	object: 'luci.ps5blu',
	method: 'plugin_update',
	params: ['force'],
	reject: true
});

const callColdBootAck = rpc.declare({
	object: 'luci.ps5blu',
	method: 'cold_boot_ack',
	reject: true
});

const callPreflight = rpc.declare({
	object: 'luci.ps5blu',
	method: 'preflight',
	reject: true
});

const callDiagnostics = rpc.declare({
	object: 'luci.ps5blu',
	method: 'diagnostics',
	reject: true
});

const callSave = rpc.declare({
	object: 'luci.ps5blu',
	method: 'save',
	params: [
		'iface', 'firmware', 'target_ip', 'target_mac', 'timeout',
		'payload_wait', 'payload_delay', 'payload_start_delay', 'payload_min_total', 'pause_odhcpd',
		'standby', 'ddp_gate', 'verbose', 'payloads'
	],
	reject: true
});

function errorMessage(err) {
	if (!err)
		return 'Unknown error';
	if (typeof err === 'string')
		return err;
	if (err.message)
		return String(err.message);
	if (err.error)
		return String(err.error);
	try {
		return JSON.stringify(err);
	} catch (e) {
		return String(err);
	}
}

function shortCommit(value) {
	return String(value || '').slice(0, 7);
}

function isInteger(value) {
	return typeof value === 'number' && isFinite(value) && Math.floor(value) === value;
}

function inRange(value, min, max) {
	return isInteger(value) && value >= min && value <= max;
}

function parseUciInt(value, fallback) {
	if (value === undefined || value === null)
		return fallback;
	const text = String(value).trim();
	if (text === '')
		return fallback;
	const n = Number(text);
	return isInteger(n) ? n : fallback;
}

function toBool(value, fallback) {
	if (value === undefined || value === null)
		return fallback;
	if (typeof value === 'boolean')
		return value;
	const text = String(value).toLowerCase();
	return text === '1' || text === 'true' || text === 'yes' ||
		text === 'on' || text === 'enabled';
}

function validIPv4(value) {
	const parts = String(value).split('.');
	if (parts.length !== 4)
		return false;
	for (let i = 0; i < 4; i++) {
		const part = parts[i];
		if (!/^[0-9]{1,3}$/.test(part))
			return false;
		if (part.length > 1 && part.charAt(0) === '0')
			return false;
		if (Number(part) > 255)
			return false;
	}
	return true;
}

function validMAC(value) {
	return /^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(String(value));
}

function sanitizePayloadName(name) {
	let base = String(name || '').replace(/^.*[\\/]/, '');
	base = base.replace(/[^A-Za-z0-9._-]/g, '_');
	base = base.replace(/^[^A-Za-z0-9]+/, '');
	base = base.replace(/\.elf$/i, '');
	if (base === '')
		base = 'payload';
	if (base.length > 76)
		base = base.slice(0, 76);
	return base + '.elf';
}

function formatSize(size) {
	const n = Number(size) || 0;
	if (n < 1024)
		return n + ' B';
	if (n < 1024 * 1024)
		return (n / 1024).toFixed(1) + ' KB';
	return (n / 1024 / 1024).toFixed(1) + ' MB';
}

function delay(ms) {
	return new Promise(function(resolve) {
		window.setTimeout(resolve, ms);
	});
}

function readConfigFromUci() {
	const values = uci.get(CONFIG, SECTION) || {};
	return {
		iface: values.iface || 'br-lan',
		firmware: values.firmware || '13.20',
		target_ip: values.target_ip || '',
		target_mac: values.target_mac || '',
		timeout: parseUciInt(values.timeout, 900),
		payload_wait: parseUciInt(values.payload_wait, 45),
		payload_delay: parseUciInt(values.payload_delay, 2),
		payload_start_delay: parseUciInt(values.payload_start_delay, 20),
		payload_min_total: parseUciInt(values.payload_min_total, 15),
		pause_odhcpd: toBool(values.pause_odhcpd, true),
		standby: toBool(values.standby, true),
		ddp_gate: toBool(values.ddp_gate, false),
		verbose: toBool(values.verbose, false)
	};
}

function buildPayloadState(payloadData) {
	const files = (payloadData && Array.isArray(payloadData.files)) ? payloadData.files : [];
	const configured = (payloadData && Array.isArray(payloadData.configured)) ? payloadData.configured : [];
	const fileMap = {};
	const result = [];
	const seen = {};

	files.forEach(function(file) {
		if (file && typeof file.name === 'string')
			fileMap[file.name] = file;
	});

	configured.forEach(function(name) {
		if (typeof name !== 'string' || seen[name])
			return;
		seen[name] = true;
		const file = fileMap[name];
		result.push({
			name: name,
			size: file ? (file.size || 0) : 0,
			exists: !!file,
			checked: true
		});
	});

	files.filter(function(file) {
		return file && typeof file.name === 'string' && !seen[file.name];
	}).sort(function(a, b) {
		return String(a.name).localeCompare(String(b.name));
	}).forEach(function(file) {
		seen[file.name] = true;
		result.push({
			name: file.name,
			size: file.size || 0,
			exists: true,
			checked: false
		});
	});

	return result;
}

return view.extend({
	load: function() {
		return uci.load(CONFIG).then(function() {
			return Promise.all([
				callStatus(),
				callPayloads(),
				callFirmwares(),
				callInterfaces()
			]);
		}).then(function(results) {
			const firmwareResult = results[2] || {};
			const interfaceResult = results[3] || {};

			return {
				status: results[0] || {},
				payloads: results[1] || {},
				firmwares: Array.isArray(firmwareResult.firmwares) ? firmwareResult.firmwares : [],
				interfaces: Array.isArray(interfaceResult.interfaces) ? interfaceResult.interfaces : [],
				config: readConfigFromUci()
			};
		}).catch(function(err) {
			return { error: errorMessage(err) };
		});
	},

	render: function(data) {
		if (data.error) {
			return E('div', { class: 'cbi-map' }, [
				E('h2', {}, 'PS5 Blu-Point'),
				E('div', { class: 'alert-message error' }, 'Load failed: ' + data.error)
			]);
		}

		const interfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
		const firmwares = Array.isArray(data.firmwares) ? data.firmwares : [];
		const initialStatus = data.status || {};
		let config = data.config || readConfigFromUci();
		let payloadState = buildPayloadState(data.payloads || {});

		let running = false;
		let enabled = false;
		let operationBusy = false;
		let optimisticRunning = null;
		let payloadRenderLock = null;

		let switchInput = null;
		let statusBadge = null;
		let statusMessage = null;
		let statusTarget = null;
		let statusDetail = null;
		let statusPayloadResults = null;
		let statusAutoDisable = null;
		let enabledWarning = null;
		let statusUpdated = null;
		let logEl = null;
		let saveButton = null;
		let uploadButton = null;
		let fileInput = null;
		let payloadListEl = null;
		let uploadStatus = null;
		let lockNote = null;
		let ifaceSelect = null;
		let firmwareSelect = null;
		let targetIpInput = null;
		let targetMacInput = null;
		let timeoutInput = null;
		let payloadWaitInput = null;
		let payloadDelayInput = null;
		let payloadStartDelayInput = null;
		let payloadMinTotalInput = null;
		let payloadNowButton = null;
        let coldBootButton = null;
		let coldBootBusy = false;
		let preflightButton = null;
		let preflightResultEl = null;
		let preflightBusy = false;
		let diagnosticsButton = null;
		let diagnosticsResultEl = null;
		let diagnosticsBusy = false;
		let pldmgrUpdateText = null;
		let pldmgrUpdateButton = null;
		let pldmgrUpdateLink = null;
		let pldmgrUpdateBusy = false;
		let upstreamUpdateText = null;
		let upstreamUpdateButton = null;
		let upstreamUpdateLink = null;
		let upstreamUpdateBusy = false;
		let pluginUpdateText = null;
		let pluginUpdateButton = null;
		let pluginUpdateLink = null;
		let pluginUpdateBusy = false;
		let pauseOdhcpdInput = null;
		let standbyInput = null;
		let ddpGateInput = null;
		let verboseInput = null;
		const configControls = [];

		function isLocked() {
			return running || operationBusy;
		}

		function selectedPayloadNames() {
			return payloadState.filter(function(entry) {
				return entry.checked;
			}).map(function(entry) {
				return entry.name;
			});
		}

		function notify(text, type) {
			ui.addNotification(null, E('p', String(text)), type || 'info');
		}

		function validateForSave() {
			config.target_ip = String(config.target_ip || '').trim();
			config.target_mac = String(config.target_mac || '').trim();

			if (config.target_ip !== '' && !validIPv4(config.target_ip)) {
				notify('Invalid target IP format. Please enter an IPv4 address.', 'error');
				return false;
			}

			if (config.target_mac !== '' && !validMAC(config.target_mac)) {
				notify('Invalid target MAC format, e.g. AA:BB:CC:DD:EE:FF.', 'error');
				return false;
			}

			if (!inRange(config.timeout, 30, 86400)) {
				notify('Timeout must be an integer between 30 and 86400.', 'error');
				return false;
			}

			if (!inRange(config.payload_wait, 1, 600)) {
				notify('elfldr wait time must be an integer between 1 and 600.', 'error');
				return false;
			}

			if (!inRange(config.payload_delay, 0, 100)) {
				notify('Payload interval must be an integer between 0 and 100.', 'error');
				return false;
			}

			if (!inRange(config.payload_start_delay, 0, 600)) {
				notify('Pre-payload start wait must be an integer between 0 and 600.', 'error');
				return false;
			}

			if (!inRange(config.payload_min_total, 0, 600)) {
				notify('Minimum cumulative boot time must be an integer between 0 and 600.', 'error');
				return false;
			}

			const missing = payloadState.filter(function(entry) {
				return entry.checked && !entry.exists;
			});

			if (missing.length > 0) {
				notify('Payload file does not exist: ' + missing[0].name + '. Please uncheck it or delete the entry.', 'error');
				return false;
			}

			return true;
		}

		function validateForStart() {
			if (!validateForSave())
				return false;

			if (config.target_ip === '' && config.target_mac === '') {
				notify('Please fill in at least the target PS5\'s IP or MAC.', 'error');
				return false;
			}

			return true;
		}

		function saveConfig() {
			return callSave(
				config.iface,
				config.firmware,
				config.target_ip || '',
				config.target_mac || '',
				String(config.timeout),
				String(config.payload_wait),
				String(config.payload_delay),
				String(config.payload_start_delay),
				String(config.payload_min_total),
				config.pause_odhcpd ? '1' : '0',
				config.standby ? '1' : '0',
				config.ddp_gate ? '1' : '0',
				config.verbose ? '1' : '0',
				selectedPayloadNames()
			).then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Save failed');
				return true;
			});
		}

		function updateControls() {
			const locked = isLocked();

			switchInput.disabled = operationBusy;
			switchInput.checked = optimisticRunning !== null ? optimisticRunning : running;

			configControls.forEach(function(control) {
				control.disabled = locked;
			});

			saveButton.disabled = locked;
			uploadButton.disabled = locked;

			lockNote.style.display = locked ? '' : 'none';
			lockNote.textContent = running
				? 'Injection is running; configuration is locked. Turn off the switch before making changes.'
				: 'Operation in progress, please wait…';

			if (payloadNowButton)
				payloadNowButton.disabled = operationBusy;

			if (payloadRenderLock !== locked)
				renderPayloads();
		}

		function renderPayloads() {
			const locked = isLocked();

			payloadListEl.textContent = '';

			if (payloadState.length === 0) {
				payloadListEl.appendChild(E('div', {
					class: 'cbi-value-description'
				}, 'No payload files. Please upload an ELF.'));
			} else {
				payloadState.forEach(function(entry) {
					const checkbox = E('input', {
						type: 'checkbox',
						class: 'cbi-input-checkbox',
						change: function(ev) {
							entry.checked = ev.target.checked;
						}
					});
					checkbox.checked = !!entry.checked;
					checkbox.disabled = locked;

					const removeButton = E('button', {
						type: 'button',
						class: 'btn cbi-button cbi-button-remove',
						style: 'padding:2px 8px;font-size:90%',
						click: function(ev) {
							ev.preventDefault();
							onDeletePayload(entry.name);
						}
					}, 'Delete');
					removeButton.disabled = locked;

					const sizeEl = E('span', {
						style: 'color:' + (entry.exists ? '#6b7280' : '#c62828') +
							';font-size:90%;white-space:nowrap'
					}, entry.exists ? formatSize(entry.size) : 'File missing');

					const row = E('div', {
						style: 'display:flex;align-items:center;gap:10px;padding:5px 0;' +
							'border-bottom:1px solid rgba(127,127,127,0.15)'
					}, [
						E('label', {
							style: 'flex:1;cursor:pointer;display:flex;align-items:center;gap:6px;min-width:0'
						}, [
							checkbox,
							E('span', { style: 'word-break:break-all' }, entry.name)
						]),
						sizeEl,
						removeButton
					]);

					payloadListEl.appendChild(row);
				});
			}

			payloadRenderLock = locked;
		}

		function onDeletePayload(name) {
			if (isLocked())
				return;

			if (!window.confirm('Delete payload "' + name + '"?'))
				return;

			operationBusy = true;
			optimisticRunning = null;
			updateControls();

			callDeletePayload(name).then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Delete failed');

				payloadState = payloadState.filter(function(entry) {
					return entry.name !== name;
				});

				notify('Deleted payload: ' + name, 'info');
			}).catch(function(err) {
				notify('Delete failed: ' + errorMessage(err), 'error');
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function applyStatus(status) {
			status = status || {};
			running = !!status.running;
			enabled = !!status.enabled;
            const coldBoot = status.cold_boot || null;

			if (logEl) {
				const log = status.log || '';
				const atTop = logEl.scrollTop <= 1;
				const previousScrollTop = logEl.scrollTop;
				const previousHeight = logEl.scrollHeight;
				const lines = String(log).replace(/\r\n?/g, '\n').split('\n');
				if (lines.length && lines[lines.length - 1] === '')
					lines.pop();
				logEl.textContent = lines.reverse().join('\n');

				if (atTop || logEl.dataset.filled !== '1')
					logEl.scrollTop = 0;
				else {
					const grown = logEl.scrollHeight - previousHeight;
					if (grown > 0)
						logEl.scrollTop = previousScrollTop + grown;
				}
				logEl.dataset.filled = '1';
			}

			const state = status.state || null;
			let label = 'Idle';
			let color = '#6b7280';

			if (running) {
				const phase = state && state.phase;
				if (phase === 'waiting_target') {
					label = 'Running · waiting for target online';
					color = '#2563eb';
				} else if (phase === 'standby') {
					label = 'Running · standby monitoring';
					color = '#2e7d32';
				} else if (phase === 'cooldown') {
					label = 'Running · waiting to retry';
					color = '#d97706';
				} else if (phase === 'injecting') {
					label = 'Running · injecting';
					color = '#d97706';
				} else if (phase === 'payload_wait') {
					label = 'Running · waiting to send payload';
					color = '#d97706';
				} else if (phase === 'sending_payloads') {
					label = 'Running · sending payload';
					color = '#d97706';
				} else if (phase === 'cleanup') {
					label = 'Running · cleanup';
					color = '#2563eb';
				} else if (phase === 'preparing') {
					label = 'Running · preparing';
					color = '#2563eb';
                } else if (phase === 'needs_cold_boot') {
					label = 'Waiting for cold start';
					color = '#c62828';
				} else if (phase === 'starting') {
					label = 'Starting';
					color = '#2563eb';
				} else {
					label = 'Running';
					color = '#2563eb';
				}
			} else if (state) {
				if (state.status === 'success') {
					label = 'Last run succeeded';
					color = '#2e7d32';
				} else if (state.status === 'partial') {
					label = 'Last run partially succeeded';
					color = '#d97706';
				} else if (state.status === 'failed') {
					label = 'Last run failed';
					color = '#c62828';
				} else if (state.status === 'stopped') {
					label = 'Stopped';
					color = '#6b7280';
				}
			}

			statusBadge.textContent = label;
			statusBadge.style.color = color;

			if (state) {
				statusMessage.textContent = state.message || (running ? 'Running…' : '');
				statusMessage.style.display = statusMessage.textContent ? '' : 'none';

				statusDetail.textContent = state.detail || '';
				statusDetail.style.display = state.detail ? '' : 'none';

				const parts = [];
				if (state.target_ip)
					parts.push('IP ' + state.target_ip);
				if (state.target_mac)
					parts.push('MAC ' + state.target_mac);
				statusTarget.textContent = parts.length ? 'Target: ' + parts.join(' / ') : '';
				statusTarget.style.display = parts.length ? '' : 'none';

				statusUpdated.textContent = state.updated
					? 'Status updated: ' + new Date(state.updated * 1000).toLocaleString()
					: '';

				if (Array.isArray(state.payloads) && state.payloads.length > 0) {
					statusPayloadResults.style.display = '';
					statusPayloadResults.textContent = state.payloads.map(function(item) {
						return (item.ok ? '✓ ' : '✗ ') + item.name +
							(item.error ? ': ' + item.error : '');
					}).join('\n');
				} else {
					statusPayloadResults.style.display = 'none';
					statusPayloadResults.textContent = '';
				}

				statusAutoDisable.style.display = state.auto_disable_failed ? '' : 'none';
			} else {
				statusMessage.textContent = running ? 'Starting…' : 'Injection not running.';
				statusMessage.style.display = '';
				statusDetail.style.display = 'none';
				statusTarget.style.display = 'none';
				statusUpdated.textContent = '';
				statusPayloadResults.style.display = 'none';
				statusAutoDisable.style.display = 'none';
			}

			enabledWarning.style.display = (enabled && !running) ? '' : 'none';

			const waitingPayloads = running && state && state.phase === 'payload_wait';
			payloadNowButton.style.display = waitingPayloads ? '' : 'none';
			payloadNowButton.disabled = operationBusy;

            const needsColdBoot = !!(coldBoot ||
				(state && (state.needs_cold_boot || state.phase === 'needs_cold_boot')));
			if (coldBootButton) {
				coldBootButton.style.display = needsColdBoot ? '' : 'none';
				coldBootButton.disabled = coldBootBusy || operationBusy;
			}

			updateControls();
		}

		function numberChangeHandler(field, fallback) {
			return function(ev) {
				const raw = String(ev.target.value).trim();
				const n = raw === '' ? NaN : Number(raw);
				if (!isInteger(n)) {
					config[field] = fallback;
					ev.target.value = String(fallback);
				} else {
					config[field] = n;
				}
			};
		}

		function onSwitchChange(ev) {
			if (operationBusy) {
				ev.target.checked = running;
				return;
			}

			if (ev.target.checked)
				startFlow();
			else
				stopFlow();
		}

		function startFlow() {
			if (!validateForStart()) {
				switchInput.checked = running;
				return;
			}

			optimisticRunning = true;
			operationBusy = true;
			updateControls();

			saveConfig().then(function() {
				return callStart();
			}).then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Start failed');
				return delay(800);
			}).then(function() {
				return callStatus().then(function(status) {
					applyStatus(status);
					const state = status && status.state;
					if (status && !status.running && state && state.status === 'failed')
						notify('Start failed: ' + (state.message || 'Unknown error'), 'error');
					else if (status && status.running)
						notify('Enabled.', 'info');
					else
						notify('Start request sent; please check status shortly.', 'info');
				}, function() {
					notify('Start request sent, but status cannot be read right now.', 'info');
				});
			}).catch(function(err) {
				notify('Start failed: ' + errorMessage(err), 'error');
				return callStatus().then(function(status) {
					applyStatus(status);
				}).catch(function() {});
			}).then(function() {
				optimisticRunning = null;
				operationBusy = false;
				updateControls();
			});
		}

		function stopFlow() {
			optimisticRunning = false;
			operationBusy = true;
			updateControls();

			callStop().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Stop failed');
				return delay(300);
			}).then(function() {
				return callStatus().then(function(status) {
					applyStatus(status);
					notify(status.running ? 'Stopping…' : 'Stopped.', 'info');
				}, function() {
					notify('Stop request sent, but status cannot be read right now.', 'info');
				});
			}).catch(function(err) {
				notify('Stop failed: ' + errorMessage(err), 'error');
				return callStatus().then(function(status) {
					applyStatus(status);
				}).catch(function() {});
			}).then(function() {
				optimisticRunning = null;
				operationBusy = false;
				updateControls();
			});
		}

		function onPayloadNow() {
			if (operationBusy)
				return;

			operationBusy = true;
			updateControls();

			callPayloadNow().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Send-now failed');
				notify('Notified to send payload immediately.', 'info');
				return delay(700).then(function() {
					return callStatus().then(function(status) {
						applyStatus(status);
					});
				});
			}).catch(function(err) {
				notify('Send-now failed: ' + errorMessage(err), 'error');
				return callStatus().then(function(status) {
					applyStatus(status);
				}).catch(function() {});
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

        function onColdBootAck() {
			if (coldBootBusy || operationBusy)
				return;

			coldBootBusy = true;
			updateControls();

			callColdBootAck().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Operation failed');

				notify(result.had_marker
					? 'PS5 restart confirmed; cold-start requirements have been cleared.'
					: 'There are no pending cold-start requests.', 'info');

				return callStatus().then(function(status) {
					applyStatus(status);
				});
			}).catch(function(err) {
				notify('Failed to clear cold-start requirements:' + errorMessage(err), 'error');
			}).then(function() {
				coldBootBusy = false;
				updateControls();
			});
		}

		function onPreflight() {
			if (preflightBusy)
				return;

			preflightBusy = true;
			preflightButton.disabled = true;
			preflightResultEl.style.display = '';
			preflightResultEl.textContent = 'Performing a pre-check (injection will not be initiated)…';

			callPreflight().then(function(result) {
				if (!result || typeof result !== 'object')
					throw new Error('Pre-check returned an invalid result');

				if (result.ok === false && result.error) {
					preflightResultEl.textContent = 'Pre-check failed:' + result.error;
					return;
				}

				const checks = Array.isArray(result.checks) ? result.checks : [];
				const lines = [];

				lines.push(result.ok
					? 'Pre-check passed (check only; no injection performed)'
					: 'Issues identified during pre-check (inspection only; no injection performed)');

				checks.forEach(function(item) {
					lines.push(
						(item.ok ? '✓ ' : '✗ ') + item.name +
						(item.detail ? ': ' + item.detail : '') +
						(item.hint ? ' (' + item.hint + ')' : '')
					);
				});

				preflightResultEl.textContent = lines.join('\n');
			}).catch(function(err) {
				preflightResultEl.textContent = 'Pre-check failed:' + errorMessage(err);
			}).then(function() {
				preflightBusy = false;
				preflightButton.disabled = false;
			});
		}

		function onDiagnostics() {
			if (diagnosticsBusy)
				return;

			diagnosticsBusy = true;
			diagnosticsButton.disabled = true;
			diagnosticsResultEl.style.display = '';
			diagnosticsResultEl.textContent = 'Generating diagnostic package…';

			callDiagnostics().then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Failed to generate diagnostic package');

				const lines = [];
				lines.push('Diagnostic package generated (' + Math.round((result.size || 0) / 1024) +
					' KB, Anonymized MAC address)');
				if (result.url)
					lines.push('Download Link: ' + window.location.origin + result.url);
				else if (result.file)
					lines.push('File location: ' + result.file);
				lines.push('');
				lines.push(result.preview || '');
				diagnosticsResultEl.textContent = lines.join('\n');

				if (result.url) {
					diagnosticsResultEl.appendChild(E('a', {
						href: result.url,
						target: '_blank',
						rel: 'noopener',
						style: 'display:inline-block;margin-top:4px'
					}, 'Open the diagnostic package'));
				}
			}).catch(function(err) {
				diagnosticsResultEl.textContent = 'Failed to generate diagnostic package: ' + errorMessage(err);
			}).then(function() {
				diagnosticsBusy = false;
				diagnosticsButton.disabled = false;
			});
		}

		function refreshPldmgrUpdate(force) {
			if (pldmgrUpdateBusy)
				return Promise.resolve();

			pldmgrUpdateBusy = true;
			if (pldmgrUpdateButton)
				pldmgrUpdateButton.disabled = true;
			if (pldmgrUpdateText) {
				pldmgrUpdateText.textContent = 'Checking pldmgr updates…';
				pldmgrUpdateText.style.color = '#6b7280';
			}

			return callPldmgrUpdate(force ? '1' : '0').then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Update check failed');

				if (pldmgrUpdateText) {
					if (result.update_available) {
						pldmgrUpdateText.textContent = 'New version v' + result.latest +
							' (built-in v' + result.current + ')';
						pldmgrUpdateText.style.color = '#b45309';
					} else {
						pldmgrUpdateText.textContent = 'Already latest (built-in v' + result.current +
							', remote v' + result.latest + ')';
						pldmgrUpdateText.style.color = '#2e7d32';
					}
				}

				if (pldmgrUpdateLink && result.url)
					pldmgrUpdateLink.href = result.url;
			}).catch(function(err) {
				if (pldmgrUpdateText) {
					pldmgrUpdateText.textContent = 'Check failed: ' + errorMessage(err);
					pldmgrUpdateText.style.color = '#c62828';
				}
			}).then(function() {
				pldmgrUpdateBusy = false;
				if (pldmgrUpdateButton)
					pldmgrUpdateButton.disabled = false;
			});
		}

		function onPldmgrUpdateClick() {
			refreshPldmgrUpdate(true);
		}

		function refreshUpstreamUpdate(force) {
			if (upstreamUpdateBusy)
				return Promise.resolve();

			upstreamUpdateBusy = true;
			if (upstreamUpdateButton)
				upstreamUpdateButton.disabled = true;
			if (upstreamUpdateText) {
				upstreamUpdateText.textContent = 'Checking upstream updates…';
				upstreamUpdateText.style.color = '#6b7280';
				upstreamUpdateText.title = '';
			}

			return callUpstreamUpdate(force ? '1' : '0').then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Update check failed');

				const current = result.current || {};
				const latest = result.latest || {};
				const currentLabel = (current.tag ? current.tag + ' · ' : '') +
					shortCommit(current.commit || 'unknown');

				if (upstreamUpdateText) {
					if (result.update_available) {
						upstreamUpdateText.textContent = 'New upstream commit found ' + shortCommit(latest.commit) +
							' (built-in ' + currentLabel + ',Upgrading requires a new version of the plugin)';
						upstreamUpdateText.style.color = '#b45309';
					} else {
						upstreamUpdateText.textContent = 'The snapshot has been verified to be consistent with the upstream main (' + currentLabel + ')';
						upstreamUpdateText.style.color = '#2e7d32';
					}

					const titleParts = [];
					if (latest.date)
						titleParts.push(latest.date);
					if (latest.subject)
						titleParts.push(latest.subject);
					upstreamUpdateText.title = titleParts.join(' · ');
				}

				if (upstreamUpdateLink) {
					upstreamUpdateLink.href = result.update_available && result.compare_url
						? result.compare_url
						: (result.url || PS5BLU_URL);
					upstreamUpdateLink.textContent = result.update_available ? 'View diff' : 'Upstream repo';
				}
			}).catch(function(err) {
				if (upstreamUpdateText) {
					upstreamUpdateText.textContent = 'Check failed: ' + errorMessage(err);
					upstreamUpdateText.style.color = '#c62828';
				}
			}).then(function() {
				upstreamUpdateBusy = false;
				if (upstreamUpdateButton)
					upstreamUpdateButton.disabled = false;
			});
		}

		function onUpstreamUpdateClick() {
			refreshUpstreamUpdate(true);
		}

		function refreshPluginUpdate(force) {
			if (pluginUpdateBusy)
				return Promise.resolve();

			pluginUpdateBusy = true;
			if (pluginUpdateButton)
				pluginUpdateButton.disabled = true;
			if (pluginUpdateText) {
				pluginUpdateText.textContent = 'Checking plugin updates…';
				pluginUpdateText.style.color = '#6b7280';
			}

			return callPluginUpdate(force ? '1' : '0').then(function(result) {
				if (!result || !result.ok)
					throw new Error(result && result.error ? result.error : 'Update check failed');

				if (pluginUpdateText) {
					if (result.update_available) {
						pluginUpdateText.textContent = 'New version v' + result.latest +
							' (current v' + result.current + ')';
						pluginUpdateText.style.color = '#b45309';
					} else {
						pluginUpdateText.textContent = 'Already latest (current v' + result.current +
							', remote v' + result.latest + ')';
						pluginUpdateText.style.color = '#2e7d32';
					}
				}

				if (pluginUpdateLink && result.url)
					pluginUpdateLink.href = result.url;
			}).catch(function(err) {
				if (pluginUpdateText) {
					pluginUpdateText.textContent = 'Check failed: ' + errorMessage(err);
					pluginUpdateText.style.color = '#c62828';
				}
			}).then(function() {
				pluginUpdateBusy = false;
				if (pluginUpdateButton)
					pluginUpdateButton.disabled = false;
			});
		}

		function onPluginUpdateClick() {
			refreshPluginUpdate(true);
		}

		function onSave() {
			if (isLocked())
				return;

			if (!validateForSave())
				return;

			operationBusy = true;
			optimisticRunning = null;
			updateControls();

			saveConfig().then(function() {
				return callStatus().then(function(status) {
					applyStatus(status);
					notify('Settings saved.', 'info');
				}, function() {
					notify('Settings saved, but status cannot be refreshed right now.', 'info');
				});
			}).catch(function(err) {
				notify('Save failed: ' + errorMessage(err), 'error');
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function onFileChosen(ev) {
			const files = ev.target.files;
			const file = files && files[0];
			ev.target.value = '';
			if (!file)
				return;
			uploadPayload(file);
		}

		function uploadPayload(file) {
			if (isLocked())
				return;

			if (!/\.elf$/i.test(file.name)) {
				notify('Only .elf files can be uploaded.', 'error');
				return;
			}

			if (!file.size) {
				notify('File is empty.', 'error');
				return;
			}

			const name = sanitizePayloadName(file.name);
			const duplicate = payloadState.some(function(entry) {
				return entry.name === name;
			});

			if (duplicate) {
				notify('A payload with the same name already exists: ' + name + '. Please delete or rename the original first.', 'error');
				return;
			}

			const form = new FormData();
			form.append('sessionid', L.env.sessionid);
			form.append('filename', PAYLOAD_DIR + '/' + name);
			form.append('filedata', file);

			operationBusy = true;
			optimisticRunning = null;
			updateControls();
			uploadStatus.textContent = 'Uploading…';

			request.post(L.env.cgi_base + '/cgi-upload', form, {
				progress: function(ev) {
					if (ev && ev.total)
						uploadStatus.textContent = 'Uploading ' +
							Math.round((ev.loaded / ev.total) * 100) + '%';
				}
			}).then(function(res) {
				const reply = res.json();
				if (reply && reply.failure)
					throw new Error(typeof reply.failure === 'string' ? reply.failure : 'Upload failed');
				return true;
			}).then(function() {
				payloadState.push({
					name: name,
					size: file.size,
					exists: true,
					checked: true
				});

				const renamed = name !== file.name
					? ' (original filename ' + file.name + ')'
					: '';

				uploadStatus.textContent = 'Uploaded: ' + name;
				notify('Uploaded ' + name + renamed + '. Please save settings to apply.', 'info');
				renderPayloads();
			}).catch(function(err) {
				uploadStatus.textContent = 'Upload failed';
				notify('Upload failed: ' + errorMessage(err), 'error');
			}).then(function() {
				operationBusy = false;
				updateControls();
			});
		}

		function row(title, field, description) {
			const fieldNode = E('div', { class: 'cbi-value-field' }, [ field ]);

			if (description)
				fieldNode.appendChild(E('div', { class: 'cbi-value-description' }, description));

			return E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, title),
				fieldNode
			]);
		}

		switchInput = E('input', {
			type: 'checkbox',
			id: 'ps5blu-switch',
			class: 'cbi-input-checkbox',
			change: onSwitchChange
		});

		statusBadge = E('strong', {
			style: 'display:inline-block;font-size:110%;margin-bottom:4px'
		}, 'Idle');
		statusMessage = E('div', {
			style: 'white-space:pre-wrap;word-break:break-word'
		}, '');
		statusTarget = E('div', { style: 'margin-top:4px' }, '');
		statusDetail = E('div', {
			style: 'margin-top:4px;white-space:pre-wrap;word-break:break-word;color:#b45309'
		}, '');
		statusPayloadResults = E('div', {
			style: 'margin-top:6px;white-space:pre-wrap;word-break:break-word'
		}, '');
		statusAutoDisable = E('div', {
			style: 'display:none;margin-top:4px;color:#b45309'
		}, 'Warning: UCI enabled was not automatically turned off after this run. Please check the configuration manually.');
		enabledWarning = E('div', {
			style: 'display:none;margin-top:4px;color:#b45309'
		}, 'Enabled in config, but the service is not currently running; click the switch to restart.');
		statusUpdated = E('div', {
			style: 'margin-top:4px;color:#6b7280;font-size:90%'
		}, '');
		payloadNowButton = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-action',
			style: 'display:none;margin-top:8px',
			click: onPayloadNow
		}, 'Send payload now');
        coldBootButton = E('button', {
			type: 'button',
			id: 'ps5blu-cold-boot-button',
			class: 'btn cbi-button cbi-button-action',
			style: 'display:none;margin-top:8px',
			click: onColdBootAck
		}, 'PS5 has been restarted (clearing the cold-start requirement)');

		const ifaceNames = interfaces.slice();
		if (ifaceNames.indexOf(config.iface) < 0)
			ifaceNames.unshift(config.iface);
		ifaceSelect = E('select', {
			class: 'cbi-input-select',
			change: function(ev) {
				config.iface = ev.target.value;
			}
		}, ifaceNames.map(function(name) {
			return E('option', { value: name }, String(name));
		}));
		ifaceSelect.value = config.iface;
		configControls.push(ifaceSelect);

		const firmwareNames = firmwares.slice();
		if (firmwareNames.indexOf(config.firmware) < 0)
			firmwareNames.unshift(config.firmware);
		firmwareSelect = E('select', {
			class: 'cbi-input-select',
			change: function(ev) {
				config.firmware = ev.target.value;
			}
		}, firmwareNames.map(function(name) {
			return E('option', { value: name }, String(name));
		}));
		firmwareSelect.value = config.firmware;
		configControls.push(firmwareSelect);

		targetIpInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			style: 'width:100%;max-width:320px',
			placeholder: '192.168.1.50',
			value: config.target_ip,
			autocomplete: 'off',
			spellcheck: 'false',
			change: function(ev) {
				config.target_ip = ev.target.value.trim();
			}
		});
		configControls.push(targetIpInput);

		targetMacInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			style: 'width:100%;max-width:320px',
			placeholder: 'AA:BB:CC:DD:EE:FF',
			value: config.target_mac,
			autocomplete: 'off',
			spellcheck: 'false',
			change: function(ev) {
				config.target_mac = ev.target.value.trim();
			}
		});
		configControls.push(targetMacInput);

		timeoutInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '30',
			max: '86400',
			step: '1',
			value: config.timeout,
			change: numberChangeHandler('timeout', 900)
		});
		configControls.push(timeoutInput);

		payloadWaitInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '1',
			max: '600',
			step: '1',
			value: config.payload_wait,
			change: numberChangeHandler('payload_wait', 45)
		});
		configControls.push(payloadWaitInput);

		payloadDelayInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '0',
			max: '100',
			step: '1',
			value: config.payload_delay,
			change: numberChangeHandler('payload_delay', 2)
		});
		configControls.push(payloadDelayInput);

		payloadStartDelayInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '0',
			max: '600',
			step: '1',
			value: config.payload_start_delay,
			change: numberChangeHandler('payload_start_delay', 20)
		});
		configControls.push(payloadStartDelayInput);

		payloadMinTotalInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			style: 'width:140px',
			min: '0',
			max: '600',
			step: '1',
			value: config.payload_min_total,
			change: numberChangeHandler('payload_min_total', 15)
		});
		configControls.push(payloadMinTotalInput);

		pauseOdhcpdInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.pause_odhcpd = ev.target.checked;
			}
		});
		pauseOdhcpdInput.checked = !!config.pause_odhcpd;
		configControls.push(pauseOdhcpdInput);

		standbyInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.standby = ev.target.checked;
			}
		});
		standbyInput.checked = !!config.standby;
		configControls.push(standbyInput);

		ddpGateInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.ddp_gate = ev.target.checked;
			}
		});
		ddpGateInput.checked = !!config.ddp_gate;
		configControls.push(ddpGateInput);
		
		verboseInput = E('input', {
			type: 'checkbox',
			class: 'cbi-input-checkbox',
			change: function(ev) {
				config.verbose = ev.target.checked;
			}
		});
		verboseInput.checked = !!config.verbose;
		configControls.push(verboseInput);

		saveButton = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-apply',
			click: onSave
		}, 'Save Settings');

		lockNote = E('div', {
			class: 'cbi-value-description',
			style: 'display:none;color:#b45309;margin-top:4px'
		}, '');

		fileInput = E('input', {
			type: 'file',
			accept: '.elf,.ELF',
			style: 'display:none',
			change: onFileChosen
		});

		uploadButton = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-action',
			click: function(ev) {
				ev.preventDefault();
				if (!isLocked())
					fileInput.click();
			}
		}, 'Choose ELF and upload');

		uploadStatus = E('span', {
			style: 'color:#6b7280;font-size:90%'
		}, '');

		payloadListEl = E('div', {});

		pluginUpdateText = E('span', {
			id: 'ps5blu-plugin-update-text',
			style: 'color:#6b7280'
		}, 'Checking plugin updates…');
		pluginUpdateButton = E('button', {
			type: 'button',
			id: 'ps5blu-plugin-update-button',
			class: 'btn cbi-button cbi-button-action',
			click: onPluginUpdateClick
		}, 'Check for updates');
		pluginUpdateLink = E('a', {
			id: 'ps5blu-plugin-update-link',
			href: PLUGIN_RELEASES_URL,
			target: '_blank',
			rel: 'noopener'
		}, 'Releases page');

		upstreamUpdateText = E('span', {
			id: 'ps5blu-upstream-update-text',
			style: 'color:#6b7280'
		}, 'Checking upstream updates…');
		upstreamUpdateButton = E('button', {
			type: 'button',
			id: 'ps5blu-upstream-update-button',
			class: 'btn cbi-button cbi-button-action',
			click: onUpstreamUpdateClick
		}, 'Check for updates');
		upstreamUpdateLink = E('a', {
			id: 'ps5blu-upstream-update-link',
			href: PS5BLU_URL,
			target: '_blank',
			rel: 'noopener'
		}, 'Upstream repo');

		pldmgrUpdateText = E('span', {
			id: 'ps5blu-pldmgr-update-text',
			style: 'color:#6b7280'
		}, 'Checking pldmgr updates…');
		pldmgrUpdateButton = E('button', {
			type: 'button',
			id: 'ps5blu-pldmgr-update-button',
			class: 'btn cbi-button cbi-button-action',
			click: onPldmgrUpdateClick
		}, 'Check for updates');
		pldmgrUpdateLink = E('a', {
			id: 'ps5blu-pldmgr-release-link',
			href: PLDMGR_URL + '/releases',
			target: '_blank',
			rel: 'noopener'
		}, 'Releases page');

		logEl = E('pre', {
			style: 'max-height:360px;overflow:auto;white-space:pre-wrap;word-break:break-all;' +
				'background:rgba(0,0,0,0.04);padding:8px;border-radius:4px;margin:0;font-size:90%'
		}, '');

        preflightButton = E('button', {
			type: 'button',
			id: 'ps5blu-preflight-button',
			class: 'btn cbi-button cbi-button-action',
			click: onPreflight
		}, 'Pre-check (no injection)');
		preflightResultEl = E('pre', {
			id: 'ps5blu-preflight-result',
			style: 'display:none;max-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-word;' +
				'background:rgba(0,0,0,0.04);padding:8px;border-radius:4px;margin:6px 0 0;font-size:90%'
		}, '');
		diagnosticsButton = E('button', {
			type: 'button',
			id: 'ps5blu-diagnostics-button',
			class: 'btn cbi-button cbi-button-action',
			click: onDiagnostics
		}, 'One-click diagnostic package');
		diagnosticsResultEl = E('pre', {
			id: 'ps5blu-diagnostics-result',
			style: 'display:none;max-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-word;' +
				'background:rgba(0,0,0,0.04);padding:8px;border-radius:4px;margin:6px 0 0;font-size:90%'
		}, '');

		const switchField = E('div', {}, [
			E('label', {
				style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
			}, [
				switchInput,
				E('span', {}, 'On / Off')
			]),
			E('div', { class: 'cbi-value-description' }, 'When enabled, it waits for the target or enters standby per the "Standby Monitoring" setting; when "Standby Monitoring" is off, it automatically turns off after one injection completes to avoid further affecting the PS5 network.')
		]);

		const statusField = E('div', {}, [
			statusBadge,
			statusMessage,
			statusTarget,
			statusDetail,
			payloadNowButton,
            coldBootButton,
			statusPayloadResults,
			statusAutoDisable,
			enabledWarning,
			statusUpdated
		]);

		const pauseOdhcpdField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			pauseOdhcpdInput,
			E('span', {}, 'Pause during injection (restore after)')
		]);

		const standbyField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			standbyInput,
			E('span', {}, 'Pause injection and enter standby when pldmgr / elfldr ports are detected')
		]);

		const ddpGateField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			ddpGateInput,
			E('span', {}, 'Enabled (required only when "Keep Network Connected" is enabled on PS5)')
		]);
		
		const verboseField = E('label', {
			style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer'
		}, [
			verboseInput,
			E('span', {}, 'Output more diagnostic information')
		]);

		const statusSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Run Status'),
			row('Enable Injection', switchField, null),
			row('DDP standby detection', ddpGateField, 'Disabled by default. When enabled, the tool uses DDP (UDP 9302) to perform a read-only check of the console standby status. If the console is in standby (620 Server Standby) or not yet ready, the injection process is paused. Upon waking from standby, the tool waits approximately 10 seconds for the system to become ready and re-verifies the port before proceeding with the injection. This feature should only be enabled if "Stay Connected to the Internet" is turned on for the PS5 (ensure that "Enable Turning On PS5 from Network" is also enabled in the PS5 settings). If "Stay Connected to the Internet" is disabled, the console goes offline when in standby; in this case, keep this feature disabled (the tool will rely solely on port status and ping, allowing for the fastest possible injection).'),
			row('Current Status', statusField, null)
		]);

		const configSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Configuration'),
			E('div', { class: 'cbi-value-description' }, 'This plugin uses IPv6 link-local addresses and DHCPv6 injection without modifying the upstream network; no RA is sent until the target is resolved.'),
			row('Network Interface', ifaceSelect, 'The LAN interface where the target PS5 resides; must have an IPv6 link-local address.'),
			row('PS5 Firmware', firmwareSelect, 'Only versions supporting full jailbreak are listed; 14.00 only has a userland vulnerability and 14.42 is patched, so neither is in the list.'),
			row('Target IP', targetIpInput, 'Optional, IPv4. Fill in at least one of IP or MAC.'),
			row('Target MAC', targetMacInput, 'Optional; supports AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF. When both are filled, ARP strictly verifies they are the same device.'),
			row('Single injection timeout (seconds)', timeoutInput, 'Range 30–86400, default 900.'),
			row('Wait before payload start (seconds)', payloadStartDelayInput, 'Range 0–600, default 20. After a successful exploit, wait this long before sending ELF to give the PS5 user time to log in and reach the home screen; if the PS5 has "auto login" enabled, set it to 5 seconds or less. Actual wait is also constrained by the next item, "Minimum cumulative boot time". If boot stops at the user selection screen, press the PS button on the PS5 during this time to log in. During the wait you can click "Send payload now" in the status bar to skip.'),
			row('Minimum cumulative boot time (seconds)', payloadMinTotalInput, 'Range 0–600, default 11; 0 means disabled. Counted from receipt of the first DHCPv6 Solicit until the first ELF is sent, wait at least this long. After upstream speedup of the exploit, a fixed wait may not be enough for the PS5 to auto-login and reach the home screen, causing the pldmgr page to be switched away by the system; the daemon reads the upstream "Exploit time" output and automatically tops up the difference.'),
			row('elfldr wait (seconds)', payloadWaitInput, 'Range 1–600, default 45. Wait for the first ELF port to become ready.'),
			row('Payload interval (seconds)', payloadDelayInput, 'Range 0–100, default 2. Wait between adjacent payloads.'),
			row('IPv6 Service', pauseOdhcpdField, 'When enabled, odhcpd is paused during injection and automatically restored afterward. If the LAN still uses IPv6, be aware of this brief impact.'),
			row('Standby Monitoring', standbyField, 'When enabled, continuously checks the target PS5\'s pldmgr (TCP 8084) and elfldr (TCP 9021): When any port is online, only monitor and do not inject; inject only when all ports are closed and PS5 is online. After closing, automatically close after one injection is completed.'),
			row('Verbose Log', verboseField, null),
			row('Save', E('div', {}, [
				saveButton,
				lockNote,
				E('div', { class: 'cbi-value-description' }, 'Saving does not start injection; click the switch above to enable.')
			]), null)
		]);

		const payloadSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Payload Management'),
			E('div', { class: 'cbi-value-description' }, 'Checked ELFs are sent to the PS5\'s elfldr (TCP 9021) in top-to-bottom order after a successful exploit. This package includes pldmgr.elf and checks it by default; since 1.4.2 the built-in one is the official v0.5.2 original uncompressed file. Payload Manager runs automatically per its autostart setting after launch. Check other ELFs as needed; newly uploaded files are appended to the end of the list.'),
			E('div', {
				style: 'display:flex;align-items:center;gap:8px;margin:8px 0'
			}, [
				fileInput,
				uploadButton,
				uploadStatus
			]),
			payloadListEl
		]);

		const pluginVersionText = initialStatus.version
			? 'Current version v' + initialStatus.version + '. '
			: '';

		const pluginUpdateSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Plugin Update'),
			E('div', { class: 'cbi-value-description' },
				pluginVersionText +
				'Checks the latest version of this plugin\'s GitHub Releases via curl on the router; results are cached for 6 hours. When a new version is found, download it from the releases page and upload/install it in System → Software.'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				pluginUpdateText,
				pluginUpdateButton,
				pluginUpdateLink
			])
		]);

		const upstreamUpdateSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Upstream ps5-blu-point Update'),
			E('div', { class: 'cbi-value-description' },
				'This package syncs the upstream ps5-blu-point main branch code. Checks the latest GitHub upstream commit via curl on the router; results are cached for 6 hours. This is informational only and will not overwrite adapted scripts on the router; upstream sync changes are released with new plugin versions.'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				upstreamUpdateText,
				upstreamUpdateButton,
				upstreamUpdateLink,
				E('a', {
					href: PLUGIN_RELEASES_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'Plugin releases page')
			])
		]);

		const pldmgrUpdateSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Payload Manager Update'),
			E('div', { class: 'cbi-value-description' },
				'This package includes Payload Manager v' + PLDMGR_VERSION +
				' (pldmgr.elf). Checks the latest GitHub release via curl on the router; results are cached for 6 hours. When a new version is found, download it from the releases page or wait for a plugin update.'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				pldmgrUpdateText,
				pldmgrUpdateButton,
				pldmgrUpdateLink
			])
		]);

		const logSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Run Log'),
			E('div', { class: 'cbi-value-description' }, 'The log is rewritten on each start; only the last 32KB is shown, with the newest log at the top.'),
			logEl
		]);
        const diagnosticsSection = E('div', { class: 'cbi-section' }, [
			E('h3', {}, 'Diagnosis and Pre-screening'),
			E('div', { class: 'cbi-value-description' },
				'The pre-check only examines the operating environment and configuration; it does not initiate any injection. The one-click diagnostic package bundles information—including version, configuration, interfaces, neighbor tables, firewall settings, `odhcpd` status, target ports, and logs—into text files located under `/www` (with MAC addresses masked), making it easier to report issues.'),
			E('div', {
				style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px'
			}, [
				preflightButton,
				diagnosticsButton
			]),
			preflightResultEl,
			diagnosticsResultEl
		]);
		const root = E('div', { class: 'cbi-map' }, [
			E('h2', {}, 'PS5 Blu-Point'),
			E('div', { class: 'cbi-map-descr' }, 'Injects PS5 Blu-Point via DHCPv6, supports port-based standby monitoring, and automatically sends ELF payloads after a successful jailbreak; includes update checks for the plugin, upstream exploit, and pldmgr.'),
			statusSection,
			configSection,
			payloadSection,
			pluginUpdateSection,
			upstreamUpdateSection,
			pldmgrUpdateSection,
            diagnosticsSection,
			logSection,
			E('div', {
				class: 'cbi-value-description',
				style: 'margin-top:16px'
			}, [
				'Plugin version v' + (initialStatus.version || 'unknown') + '.',
				E('br', {}),
				'Project source: ',
				E('a', {
					href: PROJECT_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'h1z1z1h16584/openwrt-ps5blu'),
				E('br', {}),
				'Components and upstream: ',
				E('a', {
					href: PS5BLU_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'Gl0ttis/ps5-blu-point'),
				'; ELF loading protocol: ',
				E('a', {
					href: ELFLDR_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'ps5-payload-dev/elfldr'),
				'; built-in ',
				E('a', {
					href: PLDMGR_URL,
					target: '_blank',
					rel: 'noopener'
				}, 'Payload Manager'),
				' (GPL-3.0).'
			])
		]);

		applyStatus(initialStatus);
		refreshPluginUpdate(false);
		refreshUpstreamUpdate(false);
		refreshPldmgrUpdate(false);

		poll.add(function() {
			if (operationBusy)
				return Promise.resolve();
			return callStatus().then(function(status) {
				applyStatus(status);
			}).catch(function() {});
		}, 3);

		return root;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
