// Dependency graph checks (protocol p.7): duplicate ids, absent required targets, self references,
// required/optional overlap and cycles over all present required + optional edges.
import { clip, ErrorList } from './errors.ts';
import { packError, type PackError, type PackModule } from './types.ts';

export interface GraphResult {
  errors: PackError[];
  byId: Map<string, PackModule>;
}

function edgesOf(module: PackModule, byId: Map<string, PackModule>): string[] {
  return [...module.required, ...module.optional].filter((t) => t !== module.id && byId.has(t));
}

/** Shortest cycle through `start` using only nodes of its strongly connected component. */
function cycleThrough(start: string, component: Set<string>, byId: Map<string, PackModule>): string[] {
  const parent = new Map<string, string>();
  const queue = [start];
  const visited = new Set([start]);
  while (queue.length > 0) {
    const node = queue.shift() as string;
    for (const next of edgesOf(byId.get(node) as PackModule, byId)) {
      if (!component.has(next)) continue;
      if (next === start) {
        const path = [node];
        let cur = node;
        while (cur !== start) {
          cur = parent.get(cur) as string;
          path.unshift(cur);
        }
        return [...path, start];
      }
      if (!visited.has(next)) {
        visited.add(next);
        parent.set(next, node);
        queue.push(next);
      }
    }
  }
  throw new Error(`invariant violated: no cycle through ${start} inside its strongly connected component`);
}

/** Tarjan's algorithm; returns components with more than one node, in a deterministic order. */
function cyclicComponents(order: string[], byId: Map<string, PackModule>): Set<string>[] {
  let counter = 0;
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const result: Set<string>[] = [];
  const connect = (v: string): void => {
    index.set(v, counter);
    low.set(v, counter);
    counter += 1;
    stack.push(v);
    onStack.add(v);
    for (const w of edgesOf(byId.get(v) as PackModule, byId)) {
      if (!index.has(w)) {
        connect(w);
        low.set(v, Math.min(low.get(v) as number, low.get(w) as number));
      } else if (onStack.has(w)) {
        low.set(v, Math.min(low.get(v) as number, index.get(w) as number));
      }
    }
    if (low.get(v) === index.get(v)) {
      const component = new Set<string>();
      for (;;) {
        const w = stack.pop() as string;
        onStack.delete(w);
        component.add(w);
        if (w === v) break;
      }
      if (component.size > 1) result.push(component);
    }
  };
  for (const id of order) if (!index.has(id)) connect(id);
  return result;
}

/** `errors` is shared with the other stages of one evaluation; the result holds its bounded list. */
export function checkGraph(modules: PackModule[], errors = new ErrorList()): GraphResult {
  const byId = new Map<string, PackModule>();
  for (const m of modules) {
    if (byId.has(m.id)) {
      errors.add(packError('PACK_FORMAT', 'duplicate_id', `module id "${m.id}" is defined more than once`, { module: m.id }));
      continue;
    }
    byId.set(m.id, m);
  }

  for (const m of byId.values()) {
    const optional = new Set(m.optional);
    m.required.forEach((target, i) => {
      if (optional.has(target)) {
        errors.add(
          packError('SCHEMA_INVALID', 'required_optional_overlap', `"${clip(target)}" is listed in both required and optional`, {
            module: m.id,
            path: `/required/${i}`,
          }),
        );
      }
    });
    (['required', 'optional'] as const).forEach((field) => {
      m[field].forEach((target, i) => {
        if (target === m.id) {
          errors.add(
            packError('DEP_CYCLE', 'self_reference', `module references itself in ${field}`, {
              module: m.id,
              path: `/${field}/${i}`,
              cycle: [m.id, m.id],
            }),
          );
        } else if (field === 'required' && !byId.has(target)) {
          // A required list can name ~100k absent ids; once the list is full they are only counted.
          if (errors.full) errors.drop('required_missing');
          else {
            errors.add(
              packError('REF_MISSING', 'required_missing', `required module "${clip(target)}" is not in the pack`, {
                module: m.id,
                path: `/required/${i}`,
              }),
            );
          }
        }
      });
    });
  }

  const order = [...byId.keys()];
  const position = new Map(order.map((id, i) => [id, i]));
  for (const component of cyclicComponents(order, byId)) {
    const start = [...component].sort((a, b) => (position.get(a) as number) - (position.get(b) as number))[0] as string;
    const cycle = cycleThrough(start, component, byId);
    errors.add(packError('DEP_CYCLE', 'dependency_cycle', `dependency cycle: ${cycle.join(' -> ')}`, { module: start, cycle }));
  }
  return { errors: errors.list(), byId };
}
