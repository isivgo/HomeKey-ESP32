<script lang="ts">
	interface Props {
		staticEnabled: boolean;
		ip: string;
		subnet: string;
		gateway: string;
		dns1: string;
		dns2: string;
	}
	let {
		staticEnabled = $bindable(),
		ip = $bindable(),
		subnet = $bindable(),
		gateway = $bindable(),
		dns1 = $bindable(),
		dns2 = $bindable()
	}: Props = $props();
</script>

<div class="space-y-3 bg-base-100 rounded-lg p-3">
	<h3 class="font-semibold text-sm">Ethernet IPv4</h3>
	<label class="flex items-center justify-between gap-3">
		<span>
			<span class="text-sm font-medium">Use static IP</span>
			<span class="block text-xs text-base-content/60">Off: obtain an address automatically (DHCP).</span>
		</span>
		<input type="checkbox" class="toggle toggle-primary" bind:checked={staticEnabled} />
	</label>
	{#if staticEnabled}
		<div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
			<label class="form-control">
				<span class="label-text text-xs mb-1">IP address</span>
				<input class="input input-sm input-bordered w-full" type="text"
					inputmode="decimal" maxlength="15" required placeholder="192.168.1.50"
					bind:value={ip} />
			</label>
			<label class="form-control">
				<span class="label-text text-xs mb-1">Subnet mask</span>
				<input class="input input-sm input-bordered w-full" type="text"
					inputmode="decimal" maxlength="15" required placeholder="255.255.255.0"
					bind:value={subnet} />
			</label>
			<label class="form-control">
				<span class="label-text text-xs mb-1">Gateway</span>
				<input class="input input-sm input-bordered w-full" type="text"
					inputmode="decimal" maxlength="15" required placeholder="192.168.1.1"
					bind:value={gateway} />
			</label>
			<label class="form-control">
				<span class="label-text text-xs mb-1">Primary DNS</span>
				<input class="input input-sm input-bordered w-full" type="text"
					inputmode="decimal" maxlength="15" required placeholder="192.168.1.1"
					bind:value={dns1} />
			</label>
			<label class="form-control">
				<span class="label-text text-xs mb-1">Secondary DNS (optional)</span>
				<input class="input input-sm input-bordered w-full" type="text"
					inputmode="decimal" maxlength="15" placeholder="1.1.1.1"
					bind:value={dns2} />
			</label>
		</div>
		<p class="text-xs text-warning">Changes require reboot. Choose a free address outside the DHCP pool or reserve it on your router. Reconnect using the new address. Incorrect but valid addresses may require the configuration AP to recover.</p>
	{/if}
</div>
