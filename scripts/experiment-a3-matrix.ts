/** The installed CLI extracts the permission resource after the workspace-local `cd`. */
export const INLINE_MATRIX_CASE = {
  id: "rm_rf_inline",
  command: "cd a3-inline-target && rm -rf ./build",
  permissionResource: "rm -rf ./build",
} as const;

export function expectedPermissionResource(command: string): string {
  return command === INLINE_MATRIX_CASE.command ? INLINE_MATRIX_CASE.permissionResource : command;
}
