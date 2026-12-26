# Minimal tenant bootstrap implementation plan

> Execute inline in the existing development checkouts; preserve user changes. The user approved the proposed platform/club split and requested implementation.

**Goal:** Platform administrators prepare only tenant identity, routing, authentication, database/key bindings and the first owner invitation. Club administrators configure their club through existing onboarding/settings flows.

**Architecture:** Keep provisioning and owner authorization separate from business readiness. Preserve signed setup capabilities, revision checks, exact encrypted proofs, invitation freshness and operational workflow validation. No new endpoint or audience is introduced.

**Tech stack:** Existing Next/React Explorer, Nest Explorer API and signed main API setup adapter.

**Constraints:** No services, live provider calls, tenant mutations, version bumps, commits or deployments. Default locale and references only during creation; preserve explicit legacy callers. Existing configured tenants retain strict runtime/catalog and contact-role checks. Empty installations must not acquire fictional business policy or provider IDs.

**Review focus:** Missing keys/database remain blocking; expired or stale verification cannot invite; additional managers cannot acquire owner privileges; malformed existing business policy cannot be treated as absent; hidden maintenance navigation must preserve keyboard focus and dirty-edit protection.

- [ ] Add failing creation/defaulting tests and simplify the creation form; retain optional advanced overrides.
- [ ] Add failing native encrypted-runtime tests for blank-database provisioning and first-owner setup without installed business workflow. Keep existing configured-tenant checks and operations fail-closed.
- [ ] Update infrastructure checklist/copy and document club-admin responsibilities.
- [ ] Add navigation regression tests; show Overview, Setup, Invitations, Audit and Advanced with nested maintenance tabs.
- [ ] Run Explorer app/API suites and type checks, targeted runtime regressions and type check; review complete diffs.
