import type { AuthPolicy } from "./types";

export function approvalAction(policy: AuthPolicy, op: string) {
  const has = (list: string[]) => list.some(x => x.trim().toUpperCase() === op);
  return has(policy.auto_ops) ? "AUTO" : has(policy.manual_ops) ? "MANUAL" : "DEFAULT";
}

export function changeApproval(policy: AuthPolicy, op: string, action: string): AuthPolicy {
  const assign = (list: string[], target: string) => {
    const rest = list.filter(x => x.trim().toUpperCase() !== op);
    return action === target ? [...rest, op] : rest;
  };
  return { ...policy, auto_ops: assign(policy.auto_ops, "AUTO"), manual_ops: assign(policy.manual_ops, "MANUAL") };
}
