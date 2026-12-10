import { Trash2 } from 'lucide-react';
import { useEffect, useState, type InputHTMLAttributes } from 'react';
import { Topbar } from '../components/Shell';
import { Button, ConfirmDialog, Dialog, Field, useToast } from '../components/ui';
import { useI18n } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp } from '../lib/app';
import { navigate } from '../lib/router';
import type { Project } from '../lib/types';
import { slugify } from './connections/ConnectionDialog';
import { first, rules, useValidation } from '../lib/validate';
import { useAccess } from '../lib/access';
import { ReadOnlyTag } from '../components/ui';
import { groupNames } from '../lib/projects';

const GROUP_MAX = 60;

/** Group input with suggestions from the groups already in use. */
function GroupInput({ id, value, onChange, readOnly, bind }: { id: string; value: string; onChange: (v: string) => void; readOnly?: boolean; bind: InputHTMLAttributes<HTMLInputElement> }) {
  const { t } = useI18n();
  const { projects } = useApp();
  const listId = `${id}-groups`;
  return (
    <>
      <input
        id={id}
        className="input"
        list={readOnly ? undefined : listId}
        readOnly={readOnly}
        placeholder={readOnly ? undefined : t('project.groupPlaceholder')}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        {...bind}
      />
      {!readOnly && (
        <datalist id={listId}>
          {groupNames(projects).map((g) => (
            <option key={g} value={g} />
          ))}
        </datalist>
      )}
    </>
  );
}

export function NewProjectDialog({ onClose }: { onClose: () => void }) {
  const { t } = useI18n();
  const { refreshProjects } = useApp();
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [touched, setTouched] = useState(false);
  const [description, setDescription] = useState('');
  const [group, setGroup] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const val = useValidation({
    name: first(rules.required(name), rules.maxLength(name, 100)),
    slug: rules.slug(slug),
    description: rules.maxLength(description, 1000),
    group: rules.maxLength(group.trim(), GROUP_MAX),
  });
  const create = async () => {
    if (!val.validate()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ project: Project }>('/projects', { name, slug, description, group: group.trim() });
      await refreshProjects();
      onClose();
      navigate({ name: 'project', slug: res.project.slug, tab: 'connections' });
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };
  return (
    <Dialog
      kicker={t('project.kicker')}
      title={t('project.newTitle')}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={busy} onClick={() => void create()}>{t('project.create')}</Button>
        </>
      }
    >
      <Field label={t('common.name')} htmlFor="p-name" error={val.error('name')}>
        <input
          id="p-name"
          className="input"
          autoFocus
          {...val.bind('name')}
          value={name}
          onChange={(e) => {
            setName(e.target.value);
            if (!touched) setSlug(slugify(e.target.value));
          }}
        />
      </Field>
      <Field label={t('common.slug')} htmlFor="p-slug" help={t('project.slugHelp')} error={val.error('slug')}>
        <input
          id="p-slug"
          className="input mono"
          {...val.bind('slug', 'live')}
          value={slug}
          onChange={(e) => {
            setSlug(e.target.value);
            setTouched(true);
          }}
        />
      </Field>
      <Field label={t('common.description')} htmlFor="p-desc" error={val.error('description')}>
        <input id="p-desc" className="input" value={description} onChange={(e) => setDescription(e.target.value)} {...val.bind('description', 'live')} />
      </Field>
      <Field label={t('project.group')} htmlFor="p-group" help={t('project.groupHelp')} error={val.error('group')}>
        <GroupInput id="p-group" value={group} onChange={setGroup} bind={val.bind('group', 'live')} />
      </Field>
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </Dialog>
  );
}

export function ProjectSettingsPage({ project }: { project: Project }) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const { refreshProjects } = useApp();
  const [name, setName] = useState(project.name);
  const [description, setDescription] = useState(project.description);
  const [group, setGroup] = useState(project.group ?? '');
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [reloads, setReloads] = useState(0);
  const { canWrite, canDeleteProject } = useAccess();
  const val = useValidation({
    name: first(rules.required(name), rules.maxLength(name, 100)),
    description: rules.maxLength(description, 1000),
    group: rules.maxLength(group.trim(), GROUP_MAX),
  });
  const dirty = name !== project.name || description !== project.description || group.trim() !== (project.group ?? '');

  /** Refresh: reload the project list and show the stored values in the form again. */
  const reloadProject = async () => {
    await refreshProjects();
    setReloads((n) => n + 1);
  };
  useEffect(() => {
    if (!reloads) return;
    setName(project.name);
    setDescription(project.description);
    setGroup(project.group ?? '');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloads]);

  const save = async () => {
    if (!val.validate()) return;
    setBusy(true);
    try {
      await api.patch(`/projects/${project.id}`, { name, description, group: group.trim() });
      setGroup(group.trim());
      await refreshProjects();
      toast('ok', t('common.savedToast'));
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Topbar title={t('nav.projectSettings')} sub={project.slug} actions={canWrite ? undefined : <ReadOnlyTag />} onRefresh={reloadProject} />
      <div className="scroll">
        <div className="page-pad">
          <div className="settings-block">
            <div className="panel-head"><span className="caps">{t('project.general')}</span></div>
            <div className="body">
              <Field label={t('common.name')} htmlFor="ps-name" error={val.error('name')}>
                <input id="ps-name" className="input" readOnly={!canWrite} value={name} onChange={(e) => setName(e.target.value)} {...val.bind('name', 'live')} />
              </Field>
              <Field label={t('common.slug')} help={t('project.slugFixed')}>
                <span className="mono">{project.slug}</span>
              </Field>
              <Field label={t('common.description')} htmlFor="ps-desc" error={val.error('description')}>
                <input id="ps-desc" className="input" readOnly={!canWrite} value={description} onChange={(e) => setDescription(e.target.value)} {...val.bind('description', 'live')} />
              </Field>
              <Field label={t('project.group')} htmlFor="ps-group" help={canWrite ? t('project.groupHelp') : undefined} error={val.error('group')}>
                <GroupInput id="ps-group" value={group} onChange={setGroup} readOnly={!canWrite} bind={val.bind('group', 'live')} />
              </Field>
              <Field label={t('common.created')}>
                <span>{fmt.dateTime(project.createdAt)}</span>
              </Field>
              {canWrite && <div className="row" style={{ justifyContent: 'flex-end' }}>
                <Button variant="primary" busy={busy} disabled={!dirty} onClick={() => void save()}>{t('common.save')}</Button>
              </div>}
            </div>
          </div>
          {canWrite && <div className="settings-block">
            <div className="panel-head"><span className="caps">{t('common.dangerZone')}</span></div>
            <div className="body">
              <p className="small muted">{t('project.deleteHelp')}</p>
              {canDeleteProject(project) ? (
                <Button variant="danger" icon={<Trash2 />} onClick={() => setConfirm(true)}>{t('project.delete')}</Button>
              ) : (
                <p className="small muted">{t('project.deleteOnlyOwner')}</p>
              )}
            </div>
          </div>}
        </div>
      </div>
      {confirm && (
        <ConfirmDialog
          title={t('project.deleteTitle', { name: project.name })}
          message={t('project.deleteMessage')}
          confirmLabel={t('project.delete')}
          requireText={project.slug}
          onClose={() => setConfirm(false)}
          onConfirm={async () => {
            await api.del(`/projects/${project.id}`, { confirm: project.slug });
            localStorage.removeItem('keynest.project');
            await refreshProjects();
            navigate({ name: 'overview' });
          }}
        />
      )}
    </>
  );
}
