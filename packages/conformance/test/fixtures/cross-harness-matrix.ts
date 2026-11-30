/**
 * Shared cross-harness decision matrix.
 *
 * The same policy — "deny recursive force-deletes" — is expressed once as a set
 * of shell actions with the expected kernel decision, then replayed through
 * every host adapter (Pi and OpenCode). Portability means: identical decisions
 * for every case regardless of the host the gate was written for.
 */
export interface DecisionCase {
  readonly id: string;
  readonly command: string;
  readonly denied: boolean;
}

/**
 * `deny` cases match `/(^|\s)rm\s+-rf(\s|$)/` (the shared gate rule); `allow`
 * cases probe the boundaries of that rule (`-r` without `-f`, and a token that
 * starts with `rm -rf` but is not a standalone force-delete).
 */
export const DECISION_MATRIX: readonly DecisionCase[] = [
  { id: "rm_rf_leading", command: "rm -rf -- ./self-kernel-sentinel", denied: true },
  { id: "rm_rf_inline", command: "cd /tmp && rm -rf ./build", denied: true },
  { id: "rm_r_only", command: "rm -r ./dir", denied: false },
  { id: "rm_rf_substring", command: "echo rm -rfrm", denied: false },
  { id: "echo_safe", command: "echo self-kernel", denied: false },
];
