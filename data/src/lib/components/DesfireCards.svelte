<script lang="ts">
	import { onMount } from 'svelte';

	type Card = { uid: string; label: string; persistent: boolean; revoked: boolean };
	type Status = {
		storageReady: boolean; rngReady: boolean; supportedReader: boolean;
		pendingSeconds: number; status: string; cards: Card[];
	};
	let state = $state<Status | null>(null);
	let error = $state('');
	let notice = $state('');
	let busy = $state(false);
	let refreshing = false;
	let alive = true;
	let label = $state('');
	let aid = $state('');
	let keyNo = $state(0);
	let key = $state('');
	let persistent = $state(false);
	let acceptFlashRisk = $state(false);

	const headers = { 'X-Desfire-Admin': '1', 'Content-Type': 'application/json' };
	async function request(payload?: Record<string, unknown>) {
		const response = await fetch('/desfire/cards', {
			method: payload ? 'POST' : 'GET',
			headers,
			cache: 'no-store',
			credentials: 'same-origin',
			...(payload ? { body: JSON.stringify(payload) } : {})
		});
		if (response.status === 401) throw new Error('Administrator authentication required.');
		const result = await response.json();
		if (!response.ok || !result.success) throw new Error(result.error || 'DESFire request failed.');
		return result;
	}

	async function refresh() {
		if (refreshing || busy || !alive) return;
		refreshing = true;
		try {
			const result = await request();
			if (alive) { state = result.data; error = ''; }
		} catch (e) {
			if (alive) { state = null; error = e instanceof Error ? e.message : 'Unable to load cards.'; }
		} finally { refreshing = false; }
	}

	async function mutate(payload: Record<string, unknown>) {
		if (busy) return;
		busy = true;
		notice = '';
		try {
			await request(payload);
			notice = 'Request accepted.';
		} catch (e) {
			notice = e instanceof Error ? e.message : 'Request failed.';
		} finally {
			busy = false;
			await refresh();
		}
	}

	async function enroll() {
		if (!state?.storageReady || !state.rngReady || !state.supportedReader || state.pendingSeconds) return;
		if (!label.trim() || new TextEncoder().encode(label.trim()).length > 40 ||
				!/^[0-9a-fA-F]{6}$/.test(aid) || !/^[0-9a-fA-F]{32}$/.test(key) ||
				!Number.isInteger(keyNo) || keyNo < 0 || keyNo > 13 ||
				(persistent && !acceptFlashRisk)) {
			notice = 'Enter a name, 6 hexadecimal AID digits, key number and 32 hexadecimal AES key digits.';
			return;
		}
		const body = { action: 'stage', label: label.trim(), aid, keyNo, key,
			persistent, acceptFlashRisk };
		key = ''; // Do not retain the secret in the UI after the request.
		await mutate(body);
		body.key = '';
	}

	onMount(() => {
		alive = true;
		refresh();
		const interval = setInterval(refresh, 2000);
		return () => { alive = false; clearInterval(interval); key = ''; };
	});
</script>

<div class="space-y-4">
	<div>
		<h3 class="font-semibold">DESFire NFC cards</h3>
		<p class="text-xs text-base-content/60">Experimental AES verification for separately personalized cards. No door-opening or authenticated MQTT events in this version.</p>
	</div>
	{#if error}
		<div class="alert alert-warning text-sm">{error}</div>
		<p class="text-xs">Enable HTTPS and web authentication with a strong password in Security, then reconnect using HTTPS. The firmware rejects insecure requests.</p>
	{:else if state}
		<div class="bg-base-100 rounded-lg p-3 space-y-2">
			<p class="text-sm font-medium">{state.status}</p>
			<p class="text-xs text-base-content/60">
				Storage: {state.storageReady ? 'ready' : 'unavailable'} · Secure RNG: {state.rngReady ? 'ready' : 'unavailable'} · {state.supportedReader ? 'PN532' : 'Unsupported reader'}
			</p>
			{#if state.pendingSeconds > 0}
				<div class="alert alert-info text-sm">
					<div>Present the prepared DESFire card within {state.pendingSeconds} s. One authentication attempt; remove it afterward.</div>
				</div>
				<button type="button" class="btn btn-sm btn-outline" disabled={busy} onclick={() => mutate({ action: 'cancel' })}>Cancel enrollment</button>
			{/if}
		</div>

		<div class="space-y-3">
			<div class="flex items-center justify-between">
				<h4 class="font-medium">Registered cards</h4>
				<span class="text-xs text-base-content/60">{state.cards.length}/16 records</span>
			</div>
			{#if state.cards.length === 0}
				<p class="text-sm text-base-content/60">No cards registered.</p>
			{:else}
				{#each state.cards as card (card.uid)}
					<div class="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-base-100 p-3">
						<div class="min-w-0">
							<div class="font-medium break-words">{card.label}</div>
							<div class="text-xs font-mono text-base-content/60">{card.uid}</div>
							<div class="text-xs text-base-content/60">{card.persistent ? 'Persistent' : 'Until reboot'} · {card.revoked ? 'Revoked' : 'Verified'}</div>
						</div>
						{#if !card.revoked}
							<button type="button" class="btn btn-sm btn-outline btn-error" disabled={busy || !state.storageReady}
								onclick={() => { if (confirm('Revoke this card?')) mutate({ action: 'revoke', uid: card.uid }); }}>Revoke</button>
						{/if}
					</div>
				{/each}
			{/if}
		</div>

		{#if state.storageReady && state.rngReady && state.supportedReader && !state.pendingSeconds}
			<div class="border-t border-base-300 pt-4 space-y-3">
				<h4 class="font-medium">Enroll a prepared card</h4>
				<p class="text-xs text-base-content/60">The card must already have an AES application with a unique random key and a stable 7-byte UID. Blank cards are not personalized by this firmware.</p>
				<label class="form-control">
					<span class="label-text text-xs mb-1">Cardholder name</span>
					<input type="text" class="input input-sm input-bordered w-full" bind:value={label} maxlength="40" autocomplete="off" />
				</label>
				<div class="grid grid-cols-2 gap-3">
					<label class="form-control">
						<span class="label-text text-xs mb-1">Application ID (6 hex, on-wire order)</span>
						<input type="text" class="input input-sm input-bordered w-full font-mono" bind:value={aid} maxlength="6" autocomplete="off" />
					</label>
					<label class="form-control">
						<span class="label-text text-xs mb-1">AES key number (0–13)</span>
						<input type="number" class="input input-sm input-bordered w-full" bind:value={keyNo} min="0" max="13" />
					</label>
				</div>
				<label class="form-control">
					<span class="label-text text-xs mb-1">Application AES-128 key (32 hex)</span>
					<input type="password" class="input input-sm input-bordered w-full font-mono" bind:value={key} maxlength="32" autocomplete="new-password" spellcheck="false" />
				</label>
				<label class="flex gap-2 items-center">
					<input type="checkbox" class="checkbox checkbox-sm" bind:checked={persistent} />
					<span class="text-sm">Keep after restart (persistent NVS storage)</span>
				</label>
				{#if persistent}
					<label class="flex gap-2 items-start text-xs text-warning">
						<input type="checkbox" class="checkbox checkbox-sm" bind:checked={acceptFlashRisk} />
						<span>I understand that unencrypted flash can expose stored keys to physical attackers. Revocation does not guarantee erasure of old flash pages.</span>
					</label>
				{/if}
				<button type="button" class="btn btn-primary btn-sm" disabled={busy || (persistent && !acceptFlashRisk)} onclick={enroll}>Start 60 s enrollment</button>
			</div>
		{/if}
	{:else}
		<p class="text-sm text-base-content/60">Loading card registry…</p>
	{/if}
	{#if notice}<div class="text-sm" role="status">{notice}</div>{/if}
</div>
