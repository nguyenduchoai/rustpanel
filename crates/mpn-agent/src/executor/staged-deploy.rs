//! Prepare a Git release outside the live checkout. Builds run only as the site user
//! and durable application data is attached after the build, before readiness checks.
use super::{
    build_site_plan_with_import, candidate_probe, execute_site_steps, execute_step, native_handoff,
    staged_journal, StagedTarget, TransactionalFileSnapshot,
};
use crate::{release_source::PreparedSource, web_rollout::readiness};
use mpn_protocol::{IsolationEngine, PlanStep, SiteConfig};
use std::path::Path;
use uuid::Uuid;

fn is_build(step: &PlanStep) -> bool {
    matches!(
        step,
        PlanStep::EnsureRuntimeInstalled { .. }
            | PlanStep::EnsurePhpExtensions { .. }
            | PlanStep::RunComposerInstall { .. }
            | PlanStep::InstallNodeDependencies { .. }
            | PlanStep::RunNodeBuildScript { .. }
            | PlanStep::SetupPythonVirtualenv { .. }
            | PlanStep::CompileGoApplication { .. }
            | PlanStep::CompileRustApplication { .. }
            | PlanStep::RunPostDeployHook { .. }
    )
}

pub(super) fn deploy(
    site: &SiteConfig,
    wordpress: bool,
    dotenv: Option<(&str, Option<&str>)>,
) -> Result<Vec<String>, String> {
    let id = Uuid::new_v4().to_string();
    let mut source = PreparedSource::stage(site, &id, true, dotenv)?;
    let mut staged = site.clone();
    staged.root_dir = source.root().to_owned();
    if let Some(vhost) = staged.custom_vhost.as_mut() {
        // An approved custom template may serve static files from the canonical checkout.
        *vhost = vhost.replace(&site.root_dir, &staged.root_dir);
    }
    let mut started_activation = false;
    let result = (|| {
        let mut plan =
            build_site_plan_with_import(&staged, wordpress).map_err(|e| e.to_string())?;
        let mut logs = Vec::new();
        let mut scratch = TransactionalFileSnapshot::new();
        for step in &plan.steps {
            if is_build(step)
                || matches!(step, PlanStep::EnsureDirectory { path, .. } if path.starts_with("/var/log/mpn/sites/"))
            {
                logs.push(execute_step(step, &mut scratch, true)?);
            }
        }
        source.attach_native()?;
        source.check_base()?;
        let health = readiness::path(site, Path::new(source.root()))?;
        if staged.isolation == IsolationEngine::NativeSystemd {
            candidate_probe::verify(&staged, &id, &health)?;
        }
        // The activated configuration pins this exact tree. The site's stable www pointer
        // stays on the previous generation until Nginx and the new service have passed.
        plan.steps.retain(|step| {
            !is_build(step)
                && !matches!(
                    step,
                    PlanStep::SyncGitCodebase { .. } | PlanStep::EnsureSystemUser { .. }
                )
                && !matches!(step, PlanStep::EnsureDirectory {path, ..} if path == &staged.root_dir)
        });
        source.check_base()?;
        let workers = crate::web_rollout::drain::workers()?;
        let vhost_path = format!("/etc/nginx/conf.d/{}.conf", site.name);
        for step in &mut plan.steps {
            if let PlanStep::WriteConfigFile { path, content, .. } = step {
                if *path == vhost_path {
                    *content = crate::runtime::nginx::render_release_vhost(
                        &staged,
                        None,
                        Some(&id),
                        wordpress,
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
        }
        staged_journal::begin(site, &plan, &id)?;
        started_activation = true;
        let native_port = if site.isolation == IsolationEngine::NativeSystemd {
            site.runtime.internal_port()
        } else {
            None
        };
        if native_port.is_some() {
            native_handoff::protect(site, &id)?;
        }
        staged_journal::activating(site)?;
        logs.extend(execute_site_steps(
            &plan,
            None,
            true,
            Some((StagedTarget::New(&mut source), &health, native_port)),
        )?);
        if let Err(e) = native_handoff::finish(&id) {
            eprintln!(
                "Site {} is serving; previous service cleanup deferred: {e}",
                site.name
            );
        }
        if let Err(e) =
            staged_journal::retain_previous(site, &id, source.previous_generation(), workers)
        {
            eprintln!(
                "Site {} is serving; retaining older checkout for inspection: {e}",
                site.name
            );
        }
        if let Err(e) = staged_journal::clear(site) {
            eprintln!("Verified site {}; journal cleanup deferred: {e}", site.name);
        }
        Ok(logs)
    })();
    if result.is_err() {
        if started_activation {
            if let Err(recovery) = staged_journal::recover(site) {
                return Err(format!(
                    "{}. Previous release recovery pending: {recovery}",
                    result.unwrap_err()
                ));
            }
            // The new configuration could briefly have served a request. Retain its
            // checkout, including files written by the app during verification.
            return Err(format!(
                "{}. Previous release restored; candidate files retained in {}",
                result.unwrap_err(),
                source.root()
            ));
        }
        if let Err(cleanup) = crate::release_source::discard(&site.name, &id) {
            return Err(format!(
                "{}. Rejected checkout cleanup: {cleanup}",
                result.unwrap_err()
            ));
        }
    }
    result
}

pub(crate) fn rollback(site: &SiteConfig, generation: &str) -> Result<Vec<String>, String> {
    let (target, previous) = crate::release_source::verify_existing_generation(site, generation)?;
    let mut staged = site.clone();
    let target_str = target.to_str().ok_or("Đường dẫn release không hợp lệ.")?;
    staged.root_dir = target_str.to_owned();
    if let Some(vhost) = staged.custom_vhost.as_mut() {
        *vhost = vhost.replace(&site.root_dir, &staged.root_dir);
    }
    let mut plan = build_site_plan_with_import(&staged, false).map_err(|e| e.to_string())?;
    let health = readiness::path(site, &target)?;
    if staged.isolation == IsolationEngine::NativeSystemd {
        candidate_probe::verify(&staged, generation, &health)?;
    }
    plan.steps.retain(|step| {
        !is_build(step)
            && !matches!(
                step,
                PlanStep::SyncGitCodebase { .. } | PlanStep::EnsureSystemUser { .. }
            )
            && !matches!(step, PlanStep::EnsureDirectory { path, .. } if path == &staged.root_dir)
    });
    let workers = crate::web_rollout::drain::workers()?;
    let vhost_path = format!("/etc/nginx/conf.d/{}.conf", site.name);
    for step in &mut plan.steps {
        if let PlanStep::WriteConfigFile { path, content, .. } = step {
            if *path == vhost_path {
                *content = crate::runtime::nginx::render_release_vhost(
                    &staged,
                    None,
                    Some(generation),
                    false,
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
    staged_journal::begin(site, &plan, generation)?;
    let native_port = if site.isolation == IsolationEngine::NativeSystemd {
        site.runtime.internal_port()
    } else {
        None
    };
    if native_port.is_some() {
        native_handoff::protect(site, generation)?;
    }
    staged_journal::activating(site)?;
    let site_root = Path::new(&site.root_dir);
    let result = execute_site_steps(
        &plan,
        None,
        true,
        Some((
            StagedTarget::Rollback {
                site_root,
                target: &target,
            },
            &health,
            native_port,
        )),
    );
    match result {
        Ok(logs) => {
            if let Err(e) = native_handoff::finish(generation) {
                eprintln!(
                    "Site {} rolled back; previous service cleanup deferred: {e}",
                    site.name
                );
            }
            if let Err(e) =
                staged_journal::retain_previous(site, generation, previous.as_deref(), workers)
            {
                eprintln!(
                    "Site {} rolled back; retaining older checkout for inspection: {e}",
                    site.name
                );
            }
            if let Err(e) = staged_journal::clear(site) {
                eprintln!(
                    "Verified rollback for {}; journal cleanup deferred: {e}",
                    site.name
                );
            }
            Ok(logs)
        }
        Err(err) => {
            if let Err(recovery) = staged_journal::recover(site) {
                return Err(format!(
                    "{err}. Previous release recovery pending: {recovery}"
                ));
            }
            Err(format!("{err}. Previous release restored."))
        }
    }
}
