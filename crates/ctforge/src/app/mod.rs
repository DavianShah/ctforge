//! Application use-case dispatch.
//!
//! Maps CLI commands to storage use cases. Presentation stays in `cli`; this
//! layer owns control flow and returns typed results the CLI renders.

pub mod inspect;

use std::path::PathBuf;

use crate::cli::{ArtifactCommand, ChallengeCommand, Cli, Command};
use crate::domain::{ChallengeId, DomainError};
use crate::fingerprint::FileFacts;
use crate::storage::{self, StorageError};

/// Outcome of running a command: text to show and whether JSON was requested.
#[derive(Debug)]
pub struct CommandOutput {
    pub ok: bool,
    /// Rendered text for stdout (human or JSON).
    pub text: String,
}

/// Run a parsed CLI invocation.
pub fn run(cli: &Cli) -> Result<CommandOutput, AppError> {
    match &cli.command {
        Command::Init { path, name } => init(path.clone(), name.clone()),
        Command::Status => status(cli),
        Command::Challenge { command } => match command {
            ChallengeCommand::Add { path, name } => challenge_add(cli, path.clone(), name.clone()),
            ChallengeCommand::List => challenge_list(cli),
            ChallengeCommand::Show {
                challenge_id_or_name,
            } => challenge_show(cli, challenge_id_or_name.clone()),
            ChallengeCommand::Remove {
                challenge_id,
                purge,
            } => challenge_remove(cli, challenge_id, *purge),
        },
        Command::Artifact { command } => match command {
            ArtifactCommand::List { challenge } => artifact_list(cli, challenge.as_deref()),
            ArtifactCommand::Show { artifact_id } => artifact_show(cli, artifact_id.clone()),
            ArtifactCommand::Verify { artifact_id } => artifact_verify(cli, artifact_id.clone()),
        },
        Command::Inspect {
            path_or_id,
            deep: _,
        } => inspect(cli, path_or_id),
        Command::Triage { target, path } => triage_command(cli, target, *path),
        Command::Extract {
            challenge,
            out,
            max_file,
            max_total,
        } => extract_command(cli, challenge, out.as_deref(), *max_file, *max_total),
        Command::Plan {
            challenge,
            profile,
            format: _,
        } => plan(cli, challenge, profile.as_deref()),
        Command::Run {
            challenge,
            profile,
            dry_run: true,
            ..
        } => plan(cli, challenge, profile.as_deref()),
        Command::Report {
            challenge,
            format,
            output,
        } => report(cli, challenge, format.as_deref(), output.as_deref()),
        Command::Cache { command } => match command {
            crate::cli::CacheCommand::Stats => cache_stats(cli),
            crate::cli::CacheCommand::Clear { dry_run } => cache_clear(cli, *dry_run),
        },
        Command::Run {
            challenge,
            profile,
            jobs,
            dry_run: false,
            yes: _,
        } => run_workflow(cli, challenge, profile.as_deref(), *jobs),
        Command::Findings { command } => match command {
            crate::cli::FindingsCommand::List {
                challenge: _,
                severity,
            } => findings_list(cli, severity.as_deref()),
            crate::cli::FindingsCommand::Show { finding_id } => {
                findings_show(cli, finding_id.clone())
            }
        },
        Command::Tools { command } => match command {
            crate::cli::ToolsCommand::List => tools_list(cli),
            crate::cli::ToolsCommand::Check { category } => tools_check(cli, category.as_deref()),
            crate::cli::ToolsCommand::Info { tool_id } => tools_info(cli, tool_id),
        },
        Command::Config { command } => match command {
            crate::cli::ConfigCommand::Show => config_show(cli),
            crate::cli::ConfigCommand::Validate => config_validate(cli),
        },
    }
}

/// List every registered tool and whether its executable resolves on PATH.
fn tools_list(cli: &Cli) -> Result<CommandOutput, AppError> {
    let path_var = std::env::var_os("PATH");
    let rows: Vec<_> = crate::tools::REGISTRY
        .iter()
        .map(|spec| {
            let resolved = crate::tools::resolve_executable(
                &std::ffi::OsString::from(spec.executable),
                None,
                path_var.as_deref(),
            );
            let available = matches!(resolved, crate::tools::Resolution::Found(_));
            (spec, available)
        })
        .collect();

    if cli.json {
        let arr: Vec<_> = rows
            .iter()
            .map(|(s, available)| {
                serde_json::json!({
                    "tool_id": s.id,
                    "display_name": s.display_name,
                    "executable": s.executable,
                    "category": s.category,
                    "available": available,
                    "capabilities": s.capabilities,
                })
            })
            .collect();
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "tools": arr }))?,
        })
    } else {
        let mut text = String::from("Tools:\n");
        for (s, available) in &rows {
            text.push_str(&format!(
                "  [{}] {} ({}) — {}\n",
                if *available { "available" } else { "missing" },
                s.id,
                s.display_name,
                s.category
            ));
        }
        Ok(CommandOutput { ok: true, text })
    }
}

/// Probe versions of tools via bounded version commands (async).
fn tools_check(cli: &Cli, category: Option<&str>) -> Result<CommandOutput, AppError> {
    let specs = crate::tools::tools_in_category(category);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::Storage(StorageError::InvalidPath(format!("runtime: {e}"))))?;

    let statuses = rt.block_on(async {
        let runner = crate::runtime::ProcessRunner::static_only();
        let mut out = Vec::new();
        for spec in specs {
            let status = crate::tools::probe_tool(
                &runner,
                spec.id,
                spec.executable,
                spec.version_args,
                std::time::Duration::from_secs(5),
            )
            .await;
            out.push((spec, status));
        }
        out
    });

    if cli.json {
        let arr: Vec<_> = statuses
            .iter()
            .map(|(s, st)| {
                serde_json::json!({
                    "tool_id": s.id,
                    "executable_path": st.executable_path.as_ref().map(|p| p.display().to_string()),
                    "availability": format!("{:?}", st.availability).to_lowercase(),
                    "version": st.version,
                    "detail": st.detail,
                })
            })
            .collect();
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "tools": arr }))?,
        })
    } else {
        let mut text = String::from("Tool check:\n");
        for (s, st) in &statuses {
            text.push_str(&format!(
                "  {}: {}",
                s.id,
                format!("{:?}", st.availability).to_lowercase()
            ));
            if let Some(v) = &st.version {
                text.push_str(&format!(" ({v})"));
            }
            if let Some(d) = &st.detail {
                text.push_str(&format!(" — {d}"));
            }
            text.push('\n');
        }
        Ok(CommandOutput { ok: true, text })
    }
}

/// Show details for one registered tool.
fn tools_info(cli: &Cli, tool_id: &str) -> Result<CommandOutput, AppError> {
    let spec = crate::tools::find_tool(tool_id).ok_or_else(|| {
        AppError::Storage(StorageError::InvalidPath(format!(
            "unknown tool: {tool_id}"
        )))
    })?;
    let path_var = std::env::var_os("PATH");
    let resolved = crate::tools::resolve_executable(
        &std::ffi::OsString::from(spec.executable),
        None,
        path_var.as_deref(),
    );
    let (available, path) = match resolved {
        crate::tools::Resolution::Found(p) => (true, Some(p.display().to_string())),
        crate::tools::Resolution::NotFound => (false, None),
    };
    if cli.json {
        let payload = serde_json::json!({
            "ok": true,
            "tool_id": spec.id,
            "display_name": spec.display_name,
            "executable": spec.executable,
            "category": spec.category,
            "available": available,
            "executable_path": path,
            "capabilities": spec.capabilities,
        });
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Tool: {} ({})\nExecutable: {}\nCategory: {}\nAvailable: {}\nPath: {}\nCapabilities: {}",
                spec.id,
                spec.display_name,
                spec.executable,
                spec.category,
                available,
                path.as_deref().unwrap_or("<not found>"),
                spec.capabilities.join(", ")
            ),
        })
    }
}

/// Show workspace configuration (manifest defaults + resolved workspace root).
fn config_show(cli: &Cli) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let m = ws.manifest();
    if cli.json {
        let payload = serde_json::json!({
            "ok": true,
            "workspace_root": ws.root().display().to_string(),
            "workspace_id": m.workspace_id.to_string(),
            "name": m.name,
            "schema_version": m.schema_version,
            "default_profile": m.default_config.default_profile,
        });
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Workspace: {} ({})\nSchema: {}\nDefault profile: {}",
                m.name,
                m.workspace_id,
                m.schema_version,
                m.default_config
                    .default_profile
                    .as_deref()
                    .unwrap_or("<none>")
            ),
        })
    }
}

/// Validate the workspace manifest and layout.
fn config_validate(cli: &Cli) -> Result<CommandOutput, AppError> {
    let root = cli.workspace.clone().unwrap_or_else(|| PathBuf::from("."));
    let health = crate::diagnostics::diagnose(&root)?;
    let ok = health.is_healthy();
    if cli.json {
        let payload = serde_json::json!({ "ok": ok, "health": health });
        Ok(CommandOutput {
            ok,
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        Ok(CommandOutput {
            ok,
            text: crate::diagnostics::render_text(&health),
        })
    }
}

/// Remove a challenge. Without `--purge`, refuses if it still has artifacts;
/// with `--purge`, deletes the challenge directory (contained within the
/// workspace). Destructive: prints exactly what was removed.
fn challenge_remove(cli: &Cli, challenge_id: &str, purge: bool) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let id = find_challenge_id(&ws, challenge_id)?;
    let index = storage::open_challenge(&ws, id)?;

    if !purge && !index.artifacts.is_empty() {
        return Err(AppError::Storage(StorageError::InvalidPath(format!(
            "challenge {} has {} artifact(s); use --purge to delete them",
            id,
            index.artifacts.len()
        ))));
    }

    storage::remove_challenge(&ws, id, purge)?;

    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "challenge_id": id.to_string(),
                "purged": purge,
            }))?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Removed challenge {}{}",
                id,
                if purge { " and its artifacts" } else { "" }
            ),
        })
    }
}

/// Report cache statistics.
fn cache_stats(cli: &Cli) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let stats = crate::cache::stats(&ws)?;
    if cli.json {
        let payload = serde_json::json!({ "ok": true, "entries": stats.entries });
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Cache: {} entr{} at {}",
                stats.entries,
                if stats.entries == 1 { "y" } else { "ies" },
                stats.path.display()
            ),
        })
    }
}

/// Clear the cache (honors --dry-run).
fn cache_clear(cli: &Cli, dry_run: bool) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let removed = crate::cache::clear(&ws, dry_run)?;
    let suffix = if dry_run {
        " (dry run: nothing removed)"
    } else {
        ""
    };
    Ok(CommandOutput {
        ok: true,
        text: format!(
            "Would remove {removed} entr{ies}{suffix}",
            ies = if removed == 1 { "y" } else { "ies" },
            suffix = suffix
        ),
    })
}

/// Produce a dry-run plan for a challenge under a profile.
fn plan(cli: &Cli, challenge: &str, profile: Option<&str>) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let idx = resolve_challenge(&ws, challenge)?;
    let revision = idx
        .artifacts
        .iter()
        .find(|a| a.is_original)
        .or_else(|| idx.artifacts.first())
        .ok_or_else(|| {
            AppError::Storage(StorageError::InvalidPath(
                "challenge has no artifacts to analyze".into(),
            ))
        })?;
    let spec = crate::workflow::profiles::resolve(profile)?;
    let artifact_path = ws.root().join(&revision.relative_path);
    let plan = crate::workflow::planner::build_plan(
        &spec.workflow,
        &artifact_path,
        std::path::Path::new(crate::workflow::planner::RUN_DIR_PLACEHOLDER),
    )
    .map_err(|e| AppError::Storage(StorageError::InvalidPath(e.to_string())))?;

    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "plan": plan,
            }))?,
        })
    } else {
        let mut text = format!(
            "Plan: {} v{} ({:?})\n",
            plan.workflow_id, plan.workflow_version, plan.execution_class
        );
        for t in &plan.tasks {
            text.push_str(&format!(
                "  {} [{}]{} deps:{:?}\n    exec: {} {:?}\n",
                t.task_key,
                t.adapter_id,
                if t.optional { " (optional)" } else { "" },
                t.depends_on,
                t.executable.as_deref().unwrap_or("<unknown adapter>"),
                t.args
            ));
        }
        text.push_str("Dry run: no task was executed.");
        Ok(CommandOutput { ok: true, text })
    }
}

/// Render a report from persisted records (Markdown; JSON is T061).
fn report(
    cli: &Cli,
    challenge: &str,
    format: Option<&str>,
    output: Option<&std::path::Path>,
) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let fmt = format.unwrap_or("md");

    let body = if fmt == "json" {
        if challenge == "*" || challenge.is_empty() {
            crate::reporting::render_json(&ws)?
        } else {
            // Single-challenge JSON: build whole report, filter to one challenge.
            let id = find_challenge_id(&ws, challenge)?;
            let mut report = crate::reporting::build_report(&ws)?;
            report
                .challenges
                .retain(|c| c.challenge_id == id.to_string());
            serde_json::to_string_pretty(&report)
                .map_err(|e| AppError::Storage(StorageError::InvalidPath(format!("json: {e}"))))?
        }
    } else if fmt == "md" {
        if challenge == "*" || challenge.is_empty() {
            crate::reporting::render_report_markdown(&ws)?
        } else {
            let id = find_challenge_id(&ws, challenge)?;
            crate::reporting::render_challenge_markdown(&ws, id)?
        }
    } else {
        return Err(AppError::Storage(StorageError::InvalidPath(format!(
            "unknown report format: {fmt} (expected md or json)"
        ))));
    };

    if let Some(path) = output {
        std::fs::write(path, &body).map_err(|source| {
            AppError::Storage(StorageError::Io {
                path: path.to_path_buf(),
                source,
            })
        })?;
        Ok(CommandOutput {
            ok: true,
            text: format!("Wrote Markdown report to {}", path.display()),
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: body,
        })
    }
}

/// List persisted findings, optionally filtered by severity.
fn findings_list(cli: &Cli, severity: Option<&str>) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let severity = match severity {
        Some(s) => Some(serde_json::from_value::<crate::domain::Severity>(
            serde_json::Value::String(s.to_string()),
        )?),
        None => None,
    };
    let findings = storage::list_findings(&ws, severity)?;
    if cli.json {
        let rows: Vec<_> = findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "finding_id": f.finding_id.to_string(),
                    "title": f.title,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "status": f.status,
                })
            })
            .collect();
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(
                &serde_json::json!({ "ok": true, "findings": rows }),
            )?,
        })
    } else if findings.is_empty() {
        Ok(CommandOutput {
            ok: true,
            text: "No findings.".into(),
        })
    } else {
        let mut text = String::from("Findings:\n");
        for f in &findings {
            text.push_str(&format!(
                "  {}  {}  [{:?}/{:?}]\n",
                f.finding_id, f.title, f.severity, f.confidence
            ));
        }
        Ok(CommandOutput { ok: true, text })
    }
}

/// Show a finding and its evidence.
fn findings_show(cli: &Cli, finding_id: String) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let id = crate::domain::FindingId::parse(&finding_id)?;
    let (finding, evidence) = storage::show_finding(&ws, id)?;
    if cli.json {
        let payload = serde_json::json!({ "ok": true, "finding": finding, "evidence": evidence });
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        let mut text = format!(
            "Finding: {}\n{}\n{}\nSeverity: {:?}  Confidence: {:?}\nEvidence ({}):\n",
            finding.finding_id,
            finding.title,
            finding.summary,
            finding.severity,
            finding.confidence,
            evidence.len()
        );
        for e in &evidence {
            text.push_str(&format!(
                "  {} [{:?}] {:?}\n",
                e.evidence_id, e.evidence_type, e.location
            ));
        }
        Ok(CommandOutput { ok: true, text })
    }
}

/// Static fingerprint inspection of a path or artifact ID.
fn inspect(cli: &Cli, path_or_id: &str) -> Result<CommandOutput, AppError> {
    if let Ok(id) = crate::domain::ArtifactId::parse(path_or_id) {
        let ws = open_workspace(cli)?;
        let facts = self::inspect::inspect_artifact(&ws, id)?;
        render_facts(cli, path_or_id, facts)
    } else {
        let path = PathBuf::from(path_or_id);
        let facts = self::inspect::inspect_path(path.clone())?;
        render_facts(cli, &path.display().to_string(), facts)
    }
}

/// Score an artifact's category fit. Accepts a challenge name/id, or a raw
/// filesystem path with `--path`. Read-only: no tool runs, nothing is executed.
fn triage_command(cli: &Cli, target: &str, as_path: bool) -> Result<CommandOutput, AppError> {
    let (path, size_bytes) = if as_path {
        let path = PathBuf::from(target);
        if !path.is_file() {
            return Err(AppError::Storage(StorageError::InvalidPath(format!(
                "input is not a regular file: {}",
                path.display()
            ))));
        }
        let size = crate::storage::file_size(&path)?;
        (path, size)
    } else {
        let ws = open_workspace(cli)?;
        let idx = resolve_challenge(&ws, target)?;
        let artifact = idx
            .artifacts
            .iter()
            .find(|a| a.is_original)
            .or_else(|| idx.artifacts.first())
            .ok_or_else(|| {
                AppError::Storage(StorageError::InvalidPath(
                    "challenge has no artifacts to triage".into(),
                ))
            })?;
        (ws.root().join(&artifact.relative_path), artifact.size_bytes)
    };

    let (text, structural) = crate::analysis::category_facts(&path, size_bytes);
    let triage = crate::analysis::triage::triage(structural.as_ref(), text.as_ref());

    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "triage": triage,
            }))?,
        })
    } else {
        let mut out = format!(
            "Triage: {} ({} bytes, entropy {:.2})\n",
            triage.format, triage.size_bytes, triage.entropy
        );
        if triage.scores.is_empty() {
            out.push_str("No category scored positively; treat as unknown.\n");
        } else {
            out.push_str(&format!(
                "Primary lead: {}\n",
                triage.primary.as_deref().unwrap_or("<none>")
            ));
            for s in &triage.scores {
                out.push_str(&format!(
                    "  {:<10} score {:>3}  profiles: {}\n",
                    s.category,
                    s.score,
                    s.profiles.join(", ")
                ));
                for (reason, points) in &s.reasons {
                    out.push_str(&format!("      {points:>+3}  {reason}\n"));
                }
            }
        }
        for note in &triage.notes {
            out.push_str(&format!("note: {note}\n"));
        }
        Ok(CommandOutput {
            ok: true,
            text: out,
        })
    }
}

/// Safely extract a ZIP challenge artifact into a contained directory.
///
/// The destination is always inside the workspace: either the caller's `--out`
/// (verified contained) or `<workspace>/exports/extract/<run-id>/`. The input
/// is bounded, and extraction never executes anything.
fn extract_command(
    cli: &Cli,
    challenge: &str,
    out: Option<&std::path::Path>,
    max_file: Option<u64>,
    max_total: Option<u64>,
) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let idx = resolve_challenge(&ws, challenge)?;
    let artifact = idx
        .artifacts
        .iter()
        .find(|a| a.is_original)
        .or_else(|| idx.artifacts.first())
        .ok_or_else(|| {
            AppError::Storage(StorageError::InvalidPath(
                "challenge has no artifacts to extract".into(),
            ))
        })?;
    let archive_path = ws.root().join(&artifact.relative_path);

    // Destination: contained `--out`, else a unique dir under the workspace exports.
    let dest = match out {
        Some(p) => {
            let candidate = if p.is_absolute() {
                p.to_path_buf()
            } else {
                ws.root().join(p)
            };
            crate::storage::resolve_within(ws.root(), &candidate)?
        }
        None => {
            let dir = ws
                .root()
                .join("exports")
                .join("extract")
                .join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&dir).map_err(|source| {
                AppError::Storage(StorageError::Io {
                    path: dir.clone(),
                    source,
                })
            })?;
            dir
        }
    };
    std::fs::create_dir_all(&dest).map_err(|source| {
        AppError::Storage(StorageError::Io {
            path: dest.clone(),
            source,
        })
    })?;

    let mut limits = crate::analysis::archive::ExtractLimits::default();
    if let Some(v) = max_file {
        limits.max_file = v;
    }
    if let Some(v) = max_total {
        limits.max_total = v;
    }

    let data = crate::analysis::read_bounded(&archive_path, limits.max_input as usize)
        .map_err(|e| AppError::Storage(StorageError::InvalidPath(format!("read archive: {e}"))))?;

    let outcome = crate::analysis::archive::extract_zip(&data, &dest, &limits)
        .map_err(|e| AppError::Storage(StorageError::InvalidPath(e.to_string())))?;

    let dest_display = dest.display().to_string();
    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "destination": dest_display,
                "extracted": outcome.extracted.iter().map(|e| serde_json::json!({
                    "path": e.relative_path, "size": e.size, "method": e.method,
                    "crc32_verified": e.crc32,
                })).collect::<Vec<_>>(),
                "skipped": outcome.skipped,
                "notes": outcome.notes,
                "total_bytes": outcome.total_bytes,
            }))?,
        })
    } else {
        let mut text = format!(
            "Extracted {} entr{} to {} ({} bytes total)\n",
            outcome.extracted.len(),
            if outcome.extracted.len() == 1 {
                "y"
            } else {
                "ies"
            },
            dest_display,
            outcome.total_bytes
        );
        for e in &outcome.extracted {
            text.push_str(&format!(
                "  {} ({} bytes, method {}, CRC verified)\n",
                e.relative_path, e.size, e.method
            ));
        }
        for s in &outcome.skipped {
            text.push_str(&format!("  skipped: {s}\n"));
        }
        text.push_str("No extracted file was executed.");
        Ok(CommandOutput { ok: true, text })
    }
}

fn render_facts(cli: &Cli, label: &str, facts: FileFacts) -> Result<CommandOutput, AppError> {
    if cli.json {
        let fmt = serde_json::json!({
            "ok": true,
            "target": label,
            "size_bytes": facts.size_bytes,
            "sha256": facts.sha256,
            "format": format!("{:?}", facts.format),
            "detection_quality": format!("{:?}", facts.detection_quality),
        });
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&fmt)?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Target: {}\nSHA-256: {}\nSize: {} bytes\nFormat: {:?}\nDetection: {:?}\nNo challenge binary was executed.",
                label, facts.sha256, facts.size_bytes, facts.format, facts.detection_quality
            ),
        })
    }
}

/// Execute a workflow profile for a challenge.
fn run_workflow(
    cli: &Cli,
    challenge: &str,
    profile: Option<&str>,
    jobs: Option<usize>,
) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let idx = resolve_challenge(&ws, challenge)?;
    let Some(c) = idx.challenge else {
        return Err(AppError::Storage(StorageError::InvalidPath(
            "challenge record missing".into(),
        )));
    };

    // A small single-thread runtime just for this command keeps the CLI simple
    // while still using the async scheduler/runner.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::Storage(StorageError::InvalidPath(format!("runtime: {e}"))))?;

    // `--jobs` can lower concurrency but never raises it above the profile's
    // safe ceiling (deep profiles run one Ghidra at a time).
    if let Some(jobs) = jobs
        && jobs == 0
    {
        return Err(AppError::Storage(StorageError::InvalidPath(
            "--jobs must be at least 1".into(),
        )));
    }
    let outcome = rt.block_on(crate::run::run_static_workflow(
        &ws,
        c.challenge_id,
        profile,
        jobs,
    ))?;

    if cli.json {
        let payload = serde_json::json!({
            "ok": outcome.summary.status == "completed",
            "run_id": outcome.run_id.to_string(),
            "profile": outcome.summary.workflow_id,
            "status": outcome.summary.status,
            "native_analysis": outcome.summary.native_analysis,
            "findings": outcome.findings,
            "tasks": outcome.summary.tasks,
        });
        Ok(CommandOutput {
            ok: outcome.summary.status == "completed",
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        let mut text = format!(
            "Run {}: {} ({})\n",
            outcome.run_id, outcome.summary.workflow_id, outcome.summary.status
        );
        text.push_str(&format!(
            "Native ELF analysis: {}\n",
            outcome.summary.native_analysis
        ));
        for t in &outcome.summary.tasks {
            text.push_str(&format!("  {} [{}]: {}\n", t.key, t.adapter_id, t.status));
        }
        text.push_str(&format!("Findings: {}\n", outcome.findings));
        Ok(CommandOutput {
            ok: outcome.summary.status == "completed",
            text,
        })
    }
}

/// Report workspace health and corruption diagnostics.
fn status(cli: &Cli) -> Result<CommandOutput, AppError> {
    let root = cli.workspace.clone().unwrap_or_else(|| PathBuf::from("."));
    let health = crate::diagnostics::diagnose(&root)?;
    let ok = health.is_healthy();
    if cli.json {
        let payload = serde_json::json!({ "ok": ok, "health": health });
        Ok(CommandOutput {
            ok,
            text: serde_json::to_string_pretty(&payload)?,
        })
    } else {
        Ok(CommandOutput {
            ok,
            text: crate::diagnostics::render_text(&health),
        })
    }
}

fn init(path: PathBuf, name: Option<String>) -> Result<CommandOutput, AppError> {
    let name = name.unwrap_or_else(|| {
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "workspace".to_string())
    });
    let ws = storage::init(&path, name)?;
    Ok(CommandOutput {
        ok: true,
        text: format!(
            "Initialized workspace at {} (id {})",
            ws.root().display(),
            ws.id()
        ),
    })
}

fn open_workspace(cli: &Cli) -> Result<storage::Workspace, AppError> {
    let root = cli.workspace.clone().unwrap_or_else(|| PathBuf::from("."));
    Ok(storage::Workspace::open(&root)?)
}

fn challenge_add(
    cli: &Cli,
    path: PathBuf,
    name: Option<String>,
) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let name = name.unwrap_or_else(|| {
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "challenge".to_string())
    });
    let outcome = storage::add_challenge(&ws, &path, name)?;
    tracing::info!(
        challenge_id = %outcome.challenge.challenge_id,
        artifact_id = %outcome.artifact.artifact_id,
        "challenge added"
    );
    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "challenge_id": outcome.challenge.challenge_id.to_string(),
                "artifact_id": outcome.artifact.artifact_id.to_string(),
                "sha256": outcome.artifact.sha256,
                "size_bytes": outcome.artifact.size_bytes,
            }))?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Added challenge {} (artifact {}, sha256 {})",
                outcome.challenge.challenge_id,
                outcome.artifact.artifact_id,
                outcome.artifact.sha256
            ),
        })
    }
}

fn challenge_list(cli: &Cli) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let challenges = storage::list_challenges(&ws)?;
    if cli.json {
        let rows: Vec<_> = challenges
            .iter()
            .map(|c| {
                serde_json::json!({
                    "challenge_id": c.challenge_id.to_string(),
                    "name": c.name,
                    "created_at": c.created_at.to_string(),
                })
            })
            .collect();
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(
                &serde_json::json!({ "ok": true, "challenges": rows }),
            )?,
        })
    } else if challenges.is_empty() {
        Ok(CommandOutput {
            ok: true,
            text: "No challenges yet.".into(),
        })
    } else {
        let mut text = String::from("Challenges:\n");
        for c in &challenges {
            text.push_str(&format!("  {}  {}\n", c.challenge_id, c.name));
        }
        Ok(CommandOutput { ok: true, text })
    }
}

fn challenge_show(cli: &Cli, id_or_name: String) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let idx = resolve_challenge(&ws, &id_or_name)?;
    let Some(c) = idx.challenge else {
        return Err(AppError::Storage(StorageError::InvalidPath(
            "challenge record missing".into(),
        )));
    };
    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "challenge": c,
                "artifacts": idx.artifacts,
            }))?,
        })
    } else {
        let mut text = format!("Challenge: {} ({})\n", c.name, c.challenge_id);
        text.push_str(&format!("Artifacts: {}\n", idx.artifacts.len()));
        for a in &idx.artifacts {
            text.push_str(&format!(
                "  {}  {}  sha256:{}  {} bytes\n",
                a.artifact_id, a.original_name, a.sha256, a.size_bytes
            ));
        }
        Ok(CommandOutput { ok: true, text })
    }
}

fn artifact_list(cli: &Cli, challenge: Option<&str>) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let mut all = Vec::new();
    if let Some(ch) = challenge {
        let id = find_challenge_id(&ws, ch)?;
        all = storage::list_artifacts(&ws, id)?;
    } else {
        for c in storage::list_challenges(&ws)? {
            all.extend(storage::list_artifacts(&ws, c.challenge_id)?);
        }
    }
    if cli.json {
        let rows: Vec<_> = all
            .iter()
            .map(|a| serde_json::json!({ "artifact_id": a.artifact_id.to_string(), "name": a.original_name, "sha256": a.sha256 }))
            .collect();
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(
                &serde_json::json!({ "ok": true, "artifacts": rows }),
            )?,
        })
    } else if all.is_empty() {
        Ok(CommandOutput {
            ok: true,
            text: "No artifacts.".into(),
        })
    } else {
        let mut text = String::from("Artifacts:\n");
        for a in &all {
            text.push_str(&format!(
                "  {}  {}  sha256:{}\n",
                a.artifact_id, a.original_name, a.sha256
            ));
        }
        Ok(CommandOutput { ok: true, text })
    }
}

fn artifact_show(cli: &Cli, artifact_id: String) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let id = parse_artifact_id(&artifact_id)?;
    let a = storage::show_artifact(&ws, id)?;
    if cli.json {
        Ok(CommandOutput {
            ok: true,
            text: serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "artifact": a }))?,
        })
    } else {
        Ok(CommandOutput {
            ok: true,
            text: format!(
                "Artifact: {} ({})\nsha256: {}\nsize: {} bytes\npath: {}",
                a.original_name, a.artifact_id, a.sha256, a.size_bytes, a.relative_path
            ),
        })
    }
}

fn artifact_verify(cli: &Cli, artifact_id: String) -> Result<CommandOutput, AppError> {
    let ws = open_workspace(cli)?;
    let id = parse_artifact_id(&artifact_id)?;
    let a = storage::show_artifact(&ws, id)?;
    let outcome = storage::verify_artifact(&ws, &a)?;
    if cli.json {
        Ok(CommandOutput {
            ok: outcome.matches,
            text: serde_json::to_string_pretty(&serde_json::json!({
                "ok": outcome.matches,
                "artifact_id": outcome.artifact_id.to_string(),
                "recorded_sha256": outcome.recorded_sha256,
                "actual_sha256": outcome.actual_sha256,
                "matches": outcome.matches,
            }))?,
        })
    } else if outcome.matches {
        Ok(CommandOutput {
            ok: true,
            text: format!("OK: {} matches recorded hash", outcome.artifact_id),
        })
    } else {
        Ok(CommandOutput {
            ok: false,
            text: format!(
                "MISMATCH: {} recorded {} but actual {}",
                outcome.artifact_id, outcome.recorded_sha256, outcome.actual_sha256
            ),
        })
    }
}

fn resolve_challenge(
    ws: &storage::Workspace,
    id_or_name: &str,
) -> Result<storage::ChallengeIndex, AppError> {
    if let Ok(id) = ChallengeId::parse(id_or_name) {
        return Ok(storage::open_challenge(ws, id)?);
    }
    let id = find_challenge_id(ws, id_or_name)?;
    Ok(storage::open_challenge(ws, id)?)
}

fn find_challenge_id(ws: &storage::Workspace, id_or_name: &str) -> Result<ChallengeId, AppError> {
    if let Ok(id) = ChallengeId::parse(id_or_name) {
        return Ok(id);
    }
    let matches: Vec<_> = storage::list_challenges(ws)?
        .into_iter()
        .filter(|c| c.name == id_or_name)
        .collect();
    match matches.len() {
        1 => Ok(matches[0].challenge_id),
        0 => Err(AppError::ChallengeNotFoundByName(id_or_name.to_string())),
        _ => Err(AppError::Storage(StorageError::InvalidPath(format!(
            "multiple challenges named {id_or_name}"
        )))),
    }
}

fn parse_artifact_id(s: &str) -> Result<crate::domain::ArtifactId, AppError> {
    crate::domain::ArtifactId::parse(s).map_err(AppError::Domain)
}

/// Typed application errors, mapped to exit codes by the binary.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    Storage(#[from] StorageError),
    #[error("{0}")]
    Domain(#[from] DomainError),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("{0} is not implemented yet")]
    NotImplemented(&'static str),
    #[error("workspace not found or not initialized")]
    WorkspaceMissing,
    #[error("no challenge named {0}")]
    ChallengeNotFoundByName(String),
}
