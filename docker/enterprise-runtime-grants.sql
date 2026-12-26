-- Run only in the separate enterprise database after migrations. Set runtime_role to an existing,
-- non-owner, non-superuser, non-BYPASSRLS login. PostgreSQL RLS still enforces the transaction tenant.
GRANT USAGE ON SCHEMA public TO :"runtime_role";
REVOKE SELECT ON public.users FROM :"runtime_role";
REVOKE SELECT (id, username, role, enabled) ON public.users FROM :"runtime_role";
GRANT SELECT ON public.enterprise_organizations, public.enterprise_memberships,
    public.enterprise_scan_jobs, public.enterprise_assets, public.enterprise_job_findings,
    public.enterprise_incidents, public.enterprise_incident_events, public.enterprise_federated_identities,
    public.enterprise_member_directory
    TO :"runtime_role";
GRANT UPDATE (name, registry_revision) ON public.enterprise_organizations TO :"runtime_role";
GRANT UPDATE (role, enabled) ON public.enterprise_memberships TO :"runtime_role";
GRANT INSERT ON public.enterprise_scan_jobs, public.enterprise_assets, public.enterprise_job_findings,
    public.enterprise_incidents, public.enterprise_incident_events TO :"runtime_role";
GRANT UPDATE (state, lease_until, attempts, fence, decision) ON public.enterprise_scan_jobs TO :"runtime_role";
GRANT UPDATE (retired) ON public.enterprise_assets TO :"runtime_role";
GRANT UPDATE (state, revision, assignee) ON public.enterprise_incidents TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON public.enterprise_oidc_attempts, public.enterprise_sessions TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON public.enterprise_rate_buckets TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_release_policies, public.enterprise_transfers,
    public.enterprise_release_attempts TO :"runtime_role";
GRANT UPDATE (status, decided_by, revision) ON public.enterprise_release_policies TO :"runtime_role";
GRANT UPDATE (purged) ON public.enterprise_transfers TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON public.enterprise_snapshot_objects TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_managed_connectors TO :"runtime_role";
GRANT UPDATE (enrollment_digest, enrollment_until, credential_digest, credential_until, last_seen, revoked_at)
    ON public.enterprise_managed_connectors TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_connector_grants, public.enterprise_connector_receipts TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON public.enterprise_incident_filters TO :"runtime_role";
GRANT UPDATE (escalated) ON public.enterprise_incidents TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_history_profiles TO :"runtime_role";
GRANT UPDATE (enabled) ON public.enterprise_history_profiles TO :"runtime_role";
GRANT UPDATE (inspection_profile) ON public.enterprise_organizations TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_tenant_indicators TO :"runtime_role";
GRANT UPDATE (incident_cursor) ON public.enterprise_organizations TO :"runtime_role";
GRANT UPDATE (inspection_completed) ON public.enterprise_scan_jobs TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON public.enterprise_retained_objects TO :"runtime_role";
GRANT UPDATE (version) ON public.enterprise_retained_objects TO :"runtime_role";
GRANT UPDATE (uninspected_images) ON public.enterprise_scan_jobs TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_admin_actions TO :"runtime_role";
GRANT SELECT, INSERT ON public.enterprise_release_mac_starts TO :"runtime_role";
