import { useState } from 'react';
import type { FormEvent } from 'react';
import { Button, Field, Modal, Notice, safeMessage } from '@linklet/ui';
import { entityId, entityName, fieldsFor, initialValues, payloadFor, relationFor, sections, validateValues } from './entities';
import type { FormValues } from './entities';
import type { Collection, Entity } from './types';

export function EntityEditor({ collection, entity, records, onClose, onSave }: {
  collection: Exclude<Collection, 'audit-events'>; entity?: Entity; records: Partial<Record<Collection, Entity[]>>;
  onClose: () => void; onSave: (payload: Record<string, unknown>, memberships?: string[]) => Promise<void>;
}) {
  const [values, setValues] = useState<FormValues>(() => initialValues(collection, entity));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  function update(key: string, value: string | string[]) {
    setValues(current => ({ ...current, [key]: value, ...(key === 'subject_type' ? { subject_id: '' } : {}), ...(key === 'vpn_id' && collection === 'configurations' ? { resource_ids: [] } : {}), ...(key === 'protocol' && value === 'icmp' ? { port_from: '', port_to: '' } : {}) }));
    setErrors(current => ({ ...current, [key]: '', ...(key === 'protocol' ? { port_from: '', port_to: '' } : {}), ...(key === 'vpn_id' ? { resource_ids: '' } : {}), ...(key === 'subject_type' ? { subject_id: '' } : {}) }));
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    const invalid = validateValues(collection, values, !!entity); setErrors(invalid); setError('');
    if (Object.keys(invalid).length) return;
    setBusy(true);
    try { await onSave(payloadFor(collection, values, !!entity), collection === 'groups' && !entity ? values.user_ids as string[] : undefined); }
    catch (caught) { setError(safeMessage(caught)); }
    finally { setBusy(false); }
  }
  const singular = collection === 'users' ? 'role' : sections.find(item => item.id === collection)?.singular ?? collection;
  return <Modal title={`${entity ? 'Edit' : 'Create'} ${singular}`} onClose={() => { if (!busy) onClose(); }} wide>
    {error && <div className="editor-error"><Notice tone="error">{error}</Notice></div>}
    <form onSubmit={submit} noValidate><div className="form-grid">
      {fieldsFor(collection, !!entity).map(field => {
        if (collection === 'groups' && !entity && field.key === 'user_ids') return null;
        const relation = relationFor(field, values);
        const options = field.options ?? (relation ? (records[relation] ?? []).filter(item => item.status !== 'revoked' && item.status !== 'denied' && (field.key !== 'resource_ids' || item.vpn_id === values.vpn_id)).map(item => ({ value: entityId(relation, item), label: entityName(item) })) : []);
        const id = `edit-${field.key}`;
        const describedBy = errors[field.key] ? `${id}-error` : field.hint ? `${id}-hint` : undefined;
        return <div key={field.key} className={field.kind === 'multi' || field.key === 'server_public_key' ? 'full-width' : ''}>
          <Field name={id} label={field.label} required={field.required || (!entity && field.key.startsWith('port_') && values.protocol !== 'icmp')} error={errors[field.key]} hint={field.hint}>
            {field.kind === 'multi' ? <div id={id} className="check-list" role="group" aria-labelledby={`${id}-label`} aria-describedby={describedBy}>
              <span id={`${id}-label`} className="sr-only">{field.label}</span>
              {options.length ? options.map(option => <label key={option.value}><input type="checkbox" checked={(values[field.key] as string[]).includes(option.value)} onChange={event => update(field.key, event.target.checked ? [...values[field.key] as string[], option.value] : (values[field.key] as string[]).filter(value => value !== option.value))} disabled={busy} />{option.label}</label>) : <p className="form-no-options">{field.key === 'resource_ids' && !values.vpn_id ? 'Select a VPN first.' : 'No eligible records. Create or approve them first.'}</p>}
            </div> : field.kind === 'select' ? <select id={id} value={String(values[field.key])} onChange={event => update(field.key, event.target.value)} aria-invalid={!!errors[field.key]} aria-describedby={describedBy} disabled={busy}>
              <option value="">Choose {field.label.toLowerCase()}</option>{options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select> : <input id={id} type={field.kind === 'number' ? 'number' : field.kind === 'datetime-local' ? 'datetime-local' : 'text'} value={String(values[field.key] ?? '')} onChange={event => update(field.key, field.key === 'country_code' ? event.target.value.toUpperCase() : event.target.value)} placeholder={field.placeholder} maxLength={field.key === 'name' || field.key === 'city' ? 80 : field.key === 'country_code' ? 2 : field.key === 'endpoint' ? 259 : 200} aria-invalid={!!errors[field.key]} aria-describedby={describedBy} disabled={busy || (values.protocol === 'icmp' && field.key.startsWith('port_'))} autoComplete="off" {...(field.kind === 'number' ? { min: 1, max: 65535, step: 1 } : {})} />}
          </Field>
        </div>;
      })}
    </div><div className="form-actions"><Button type="button" variant="secondary" onClick={onClose} disabled={busy}>Cancel</Button><Button type="submit" busy={busy}>{entity ? 'Save changes' : `Create ${singular}`}</Button></div></form>
  </Modal>;
}
