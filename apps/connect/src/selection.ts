import type { Catalog } from './types';

export function sameSelection(left: string[], right: string[]) {
  return left.length === right.length && left.every(id => right.includes(id));
}

export function selectionConflicts(catalog: Catalog, selected: string[]) {
  const routes = catalog.vpns.flatMap(vpn => vpn.configurations.filter(configuration => selected.includes(configuration.id)).flatMap(configuration => configuration.resources.map(resource => ({ vpn_id: vpn.id, vpn_name: vpn.name, destination: resource.destination }))));
  const conflicts: { left: string; right: string; left_vpn: string; right_vpn: string }[] = [];
  for (let left = 0; left < routes.length; left += 1) {
    for (let right = left + 1; right < routes.length; right += 1) {
      if (routes[left].vpn_id === routes[right].vpn_id) continue;
      const first = range(routes[left].destination); const second = range(routes[right].destination);
      if (first && second && first[0] <= second[1] && second[0] <= first[1] && !conflicts.some(item => item.left === routes[left].destination && item.right === routes[right].destination)) {
        conflicts.push({ left: routes[left].destination, right: routes[right].destination, left_vpn: routes[left].vpn_name, right_vpn: routes[right].vpn_name });
      }
    }
  }
  return conflicts;
}

function range(value: string) {
  const [address, prefix = '32'] = value.split('/'); const parts = address.split('.'); const bits = Number(prefix);
  if (parts.length !== 4 || !parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255) || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const integer = parts.reduce((sum, part) => sum * 256 + Number(part), 0); const size = 2 ** (32 - bits);
  return [Math.floor(integer / size) * size, Math.floor(integer / size) * size + size - 1] as const;
}
