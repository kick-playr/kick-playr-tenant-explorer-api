import { provisioningGuide } from './policy.js';

interface Keys {
  status: string;
  files: { kind: string; status: string }[];
}
interface Evidence {
  steps: ReturnType<typeof provisioningGuide>['steps'];
  clerk: unknown;
  emailConfigured: boolean;
  claimsVerified?: boolean;
  verificationFresh?: boolean;
  verification: { checks: Record<string, string> } | null;
}
export interface StepCompletion {
  status: 'configured' | 'verified';
  detail: string;
}
/** Presence and live verification are distinct. Never use operator checkboxes as evidence. */
export function setupChecklist(
  guide: Evidence,
  mongo: { configured: boolean; source: string | null },
  keySetup: { registered: boolean; local?: Keys | null },
  keys: Keys,
) {
  const localKeys = keySetup.local ?? keys;
  const keysPresent = localKeys.status === 'connected' &&
    ['wrapping', 'index', 'control'].every(kind =>
      localKeys.files.filter(file => file.kind === kind && file.status === 'available').length === 1,
    );
  const verified = (name: string) => guide.verificationFresh === true &&
    guide.verification?.checks[name] === 'verified';
  const present = (detail: string): StepCompletion => ({ status: 'configured', detail });
  const checked = (detail: string): StepCompletion => ({ status: 'verified', detail });
  const completion: Record<string, StepCompletion | undefined> = {
    clerk: guide.clerk ? present('Clerk-Issuer, APP-Origin und Einladungsbindung sind serverseitig hinterlegt. Anmeldung und Weiterleitungen bei der ersten Anmeldung prüfen.') : undefined,
    claims: guide.claimsVerified ? checked('Die erste Vereinsadmin-Anmeldung und das Onboarding wurden bestätigt.') : undefined,
    mongodb: mongo.configured && mongo.source === 'runtime'
      ? verified('mongodb') ? checked('Datenbankverbindung für den aktuellen Konfigurationsstand geprüft.') : present('Datenbank-URL und Runtime-Zuordnung sind hinterlegt. Verbindung noch live prüfen.')
      : undefined,
    keys: keysPresent ? verified('keys') ? checked('Vereinsschlüssel serverseitig geprüft.') : present('Wrapping-, Index- und Control-Schlüssel sind vorhanden und gültig.') : undefined,
    custody: keysPresent && keySetup.registered
      ? verified('keys') && verified('runtime') ? checked('Schlüssel und Runtime-Zuordnung in beiden APIs geprüft.') : present('Schlüsselzuordnung ist registriert. Übereinstimmung beider APIs noch live prüfen.')
      : undefined,
    email: guide.emailConfigured ? verified('email') ? checked('Plattform-SMTP-Verbindung geprüft; es wurde keine Einladung gesendet.') : present('Plattform-E-Mail ist konfiguriert. Verbindung noch live prüfen.') : undefined,
  };
  return guide.steps.map(step => ({ ...step, completion: completion[step.id] }));
}
