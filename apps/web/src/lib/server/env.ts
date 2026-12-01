import "server-only";

export function env(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`Environment ${name} belum diisi`);
  return value;
}
