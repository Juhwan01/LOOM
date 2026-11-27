// Scope of the current work (design 26): the owning team of the work's project wins; an explicit
// team is used as given; with neither, the user must confirm a team: home and collaborating teams
// are never loaded together. Roles are the primary plus secondary roles (perspectives, not
// permissions). Only ids that still exist in the active pack are used.
import type { ResolveContext } from '../pack/override.ts';
import type { Catalog } from '../profile/catalog.ts';
import type { Problem } from '../profile/files.ts';
import type { Profile } from '../profile/profile.ts';

export interface Work {
  project?: string;
  team?: string;
}

export type WorkScope =
  | { status: 'resolved'; source: 'project' | 'team'; team: string; project?: string; roles: string[]; context: ResolveContext }
  | { status: 'needs_confirmation'; candidates: string[]; roles: string[] }
  | { status: 'rejected'; errors: Problem[] };

type ScopeProfile = Pick<Profile, 'primary_team' | 'collaborating_teams' | 'primary_role' | 'secondary_roles'>;

export function workScope(profile: ScopeProfile, work: Work, catalog: Catalog): WorkScope {
  const teams = new Set(catalog.teams.map((t) => t.id));
  const knownRoles = new Set(catalog.roles.map((r) => r.id));
  const roles = [profile.primary_role, ...profile.secondary_roles].filter((id) => knownRoles.has(id));
  if (work.project !== undefined) {
    const project = catalog.projects.find((p) => p.id === work.project);
    if (project === undefined) return { status: 'rejected', errors: [{ rule: 'scope_project_unknown', message: `"${work.project}" is not a project of the active Process Pack`, field: 'project' }] };
    if (work.team !== undefined && work.team !== project.team_ref) {
      return {
        status: 'rejected',
        errors: [{ rule: 'scope_team_mismatch', message: `project "${project.id}" is owned by team "${project.team_ref}", not "${work.team}"`, field: 'team' }],
      };
    }
    return { status: 'resolved', source: 'project', team: project.team_ref, project: project.id, roles, context: { team: project.team_ref, project: project.id, roles } };
  }
  if (work.team !== undefined) {
    if (!teams.has(work.team)) return { status: 'rejected', errors: [{ rule: 'scope_team_unknown', message: `"${work.team}" is not a team of the active Process Pack`, field: 'team' }] };
    return { status: 'resolved', source: 'team', team: work.team, roles, context: { team: work.team, roles } };
  }
  const candidates = [profile.primary_team, ...profile.collaborating_teams].filter((id) => teams.has(id));
  return { status: 'needs_confirmation', candidates, roles };
}
