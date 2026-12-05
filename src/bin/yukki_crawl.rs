use std::{
    env,
    error::Error,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{atomic::AtomicUsize, Arc},
};

use uuid::Uuid;

use yukkios::{
    crawler::{
        merge_crawl_reports, Crawler, CrawlerConfig, CrawlerExecutionOutputSink,
        CrawlerPageProcessor,
    },
    crawler_bootstrap::BootstrapManifest,
    crawler_data_exec::{CrawlerDataExecutor, DEFAULT_DATA_EXEC_FUEL},
    CrawlFabricConfig, CrawlFrontierApi, CrawlerFabric, OverhauledCrawlFrontierClient,
    OverhauledCrawlFrontierConfig,
};

struct DirectoryOutputSink {
    directory: PathBuf,
    run_id: String,
}

impl DirectoryOutputSink {
    fn new(directory: impl AsRef<Path>) -> Result<Self, Box<dyn Error>> {
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;
        Ok(Self {
            directory,
            run_id: Uuid::new_v4().simple().to_string(),
        })
    }
}

impl CrawlerExecutionOutputSink for DirectoryOutputSink {
    fn store(
        &self,
        page_key_sha256: &str,
        _input_sha256: &str,
        output_sha256: &str,
        output: &[u8],
    ) -> Result<String, String> {
        // Both names are host-generated lowercase SHA-256 values, not guest
        // strings or URLs. create_new prevents following/replacing a symlink.
        let filename = format!("{}-{page_key_sha256}-{output_sha256}.bin", self.run_id);
        let path = self.directory.join(&filename);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
        if let Err(error) = file.write_all(output).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(format!("cannot persist {}: {error}", path.display()));
        }
        Ok(filename)
    }
}

fn usage() {
    eprintln!(
        "Usage: yukki_crawl --seed URL --allow-domain DOMAIN --wasm FILE [options]\n\
         Options:\n\
           --seed URL                  Seed URL (repeatable)\n\
           --seed-manifest FILE        Bounded JSON source manifest\n\
           --discover-registered-sources Fetch registered sitemap/feed endpoints (opt-in)\n\
           --allow-domain DOMAIN       Allowed DNS domain/subdomains (repeatable)\n\
           --wasm FILE                 Compiled crawler-wasm extractor guest (.wasm)\n\
           --output FILE               JSON report path (default crawl-report.json)\n\
           --execute-wasm FILE         Run this processor on fetched pages (including Frontier workers)\n\
           --execution-output-dir DIR  Store processor results (default crawler-execution-output)\n\
           --execution-fuel N          Fuel per page (default 10000000; max 1000000000)\n\
           --max-pages N               Maximum attempted pages (default 100)\n\
           --depth N                   Link-discovery depth (default 2)\n\
           --concurrency N             Parallel fetch/extraction jobs (default 8)\n\
           --fabric-workers N          Use bounded local or remote frontier workers\n\
           --coordinator-url URL       Overhauled HTTPS frontier origin\n\
           --coordinator-identity PEM  Client certificate + private key PEM\n\
           --coordinator-ca PEM        Overhauled server CA PEM\n\
           --tenant ID                 mTLS-bound tenant ID\n\
           --worker-id ID              mTLS-bound worker ID\n\
           --frontier-seed-only        Seed the remote frontier without starting workers\n\
           --frontier-worker-only      Work an already-seeded remote frontier\n\
           --max-page-bytes N          Maximum HTML bytes per page (default 1048576)\n\
           --max-total-bytes N         Crawl-wide downloaded byte ceiling (default 67108864)\n\
           --delay-ms N                Minimum delay between requests per host (default 500)\n\
           --timeout-secs N            Per-request timeout (default 15)\n\
         Processor outputs are separate binary files; crawled page scripts are never executed."
    );
}

fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, Box<dyn Error>> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value").into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut seeds = Vec::new();
    let mut domains = Vec::new();
    let mut seed_manifest_path = None;
    let mut discover_registered_sources = false;
    let mut wasm_path = None;
    let mut execute_wasm_path = None;
    let mut execution_output_dir = "crawler-execution-output".to_string();
    let mut execution_output_dir_supplied = false;
    let mut execution_fuel = DEFAULT_DATA_EXEC_FUEL;
    let mut execution_fuel_supplied = false;
    let mut fabric_workers = None;
    let mut coordinator_url = None;
    let mut coordinator_identity = None;
    let mut coordinator_ca = None;
    let mut tenant = None;
    let mut worker_id = None;
    let mut frontier_seed_only = false;
    let mut frontier_worker_only = false;
    let mut output = "crawl-report.json".to_string();
    let mut config = CrawlerConfig::default();
    let mut args = env::args().skip(1);

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--help" | "-h" => {
                usage();
                return Ok(());
            }
            "--seed" => seeds.push(value(&mut args, "--seed")?),
            "--seed-manifest" => seed_manifest_path = Some(value(&mut args, "--seed-manifest")?),
            "--discover-registered-sources" => discover_registered_sources = true,
            "--allow-domain" => domains.push(value(&mut args, "--allow-domain")?),
            "--wasm" => wasm_path = Some(value(&mut args, "--wasm")?),
            "--execute-wasm" => execute_wasm_path = Some(value(&mut args, "--execute-wasm")?),
            "--execution-output-dir" => {
                execution_output_dir = value(&mut args, "--execution-output-dir")?;
                execution_output_dir_supplied = true;
            }
            "--execution-fuel" => {
                execution_fuel = value(&mut args, "--execution-fuel")?.parse()?;
                execution_fuel_supplied = true;
            }
            "--output" => output = value(&mut args, "--output")?,
            "--max-pages" => config.max_pages = value(&mut args, "--max-pages")?.parse()?,
            "--depth" => config.max_depth = value(&mut args, "--depth")?.parse()?,
            "--concurrency" => {
                config.max_concurrency = value(&mut args, "--concurrency")?.parse()?
            }
            "--fabric-workers" => {
                fabric_workers = Some(value(&mut args, "--fabric-workers")?.parse::<usize>()?)
            }
            "--coordinator-url" => coordinator_url = Some(value(&mut args, "--coordinator-url")?),
            "--coordinator-identity" => {
                coordinator_identity = Some(value(&mut args, "--coordinator-identity")?)
            }
            "--coordinator-ca" => coordinator_ca = Some(value(&mut args, "--coordinator-ca")?),
            "--tenant" => tenant = Some(value(&mut args, "--tenant")?),
            "--worker-id" => worker_id = Some(value(&mut args, "--worker-id")?),
            "--frontier-seed-only" => frontier_seed_only = true,
            "--frontier-worker-only" => frontier_worker_only = true,
            "--max-page-bytes" => {
                config.max_page_bytes = value(&mut args, "--max-page-bytes")?.parse()?
            }
            "--max-total-bytes" => {
                config.max_total_bytes = value(&mut args, "--max-total-bytes")?.parse()?
            }
            "--delay-ms" => {
                config.per_domain_delay =
                    std::time::Duration::from_millis(value(&mut args, "--delay-ms")?.parse()?)
            }
            "--timeout-secs" => {
                config.request_timeout =
                    std::time::Duration::from_secs(value(&mut args, "--timeout-secs")?.parse()?)
            }
            unknown => return Err(format!("unknown argument: {unknown}").into()),
        }
    }

    let manifest = seed_manifest_path
        .as_deref()
        .map(BootstrapManifest::load)
        .transpose()?;
    if let Some(manifest) = &manifest {
        let manifest_domains = manifest.allowed_domains();
        if domains.is_empty() {
            domains.extend(manifest_domains);
        } else {
            let configured = domains
                .iter()
                .map(|domain| {
                    domain
                        .trim()
                        .trim_start_matches('.')
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .collect::<Vec<_>>();
            for domain in &manifest_domains {
                let permitted = configured.iter().any(|allowed| {
                    domain == allowed
                        || domain
                            .strip_suffix(allowed)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                });
                if !permitted {
                    return Err(format!(
                        "manifest domain {domain} is broader than or outside the CLI --allow-domain policy"
                    ).into());
                }
            }
        }
        seeds.extend(manifest.seed_urls());
    }
    if discover_registered_sources && manifest.is_none() {
        return Err("--discover-registered-sources requires --seed-manifest".into());
    }
    if discover_registered_sources && frontier_worker_only {
        return Err(
            "--discover-registered-sources cannot be used in frontier-worker-only mode".into(),
        );
    }
    if frontier_seed_only && execute_wasm_path.is_some() {
        return Err(
            "--execute-wasm is a worker-side stage; supply it to worker invocations, not --frontier-seed-only"
                .into(),
        );
    }
    config.allowed_domains = domains;
    if manifest.is_some() && seeds.is_empty() && !frontier_worker_only {
        println!(
            "Bootstrap empty: manifest contains no source seeds; no network requests were made."
        );
        return Ok(());
    }
    let wasm_path = match wasm_path {
        Some(path) => path,
        None => {
            usage();
            return Err("--wasm is required".into());
        }
    };
    if execute_wasm_path.is_none() && (execution_output_dir_supplied || execution_fuel_supplied) {
        return Err("--execution-output-dir and --execution-fuel require --execute-wasm".into());
    }
    if execute_wasm_path.is_some() && !(1..=1_000_000_000).contains(&execution_fuel) {
        return Err("--execution-fuel must be in 1..=1000000000".into());
    }

    let remote_values = [
        coordinator_url.is_some(),
        coordinator_identity.is_some(),
        coordinator_ca.is_some(),
        tenant.is_some(),
        worker_id.is_some(),
    ];
    let remote_requested = remote_values.iter().any(|value| *value);
    if remote_requested && remote_values.iter().any(|value| !*value) {
        return Err("--coordinator-url, --coordinator-identity, --coordinator-ca, --tenant and --worker-id must be supplied together".into());
    }
    if frontier_seed_only && frontier_worker_only {
        return Err(
            "--frontier-seed-only and --frontier-worker-only are mutually exclusive".into(),
        );
    }
    if frontier_worker_only && (!seeds.is_empty() || manifest.is_some()) {
        return Err("--frontier-worker-only cannot be combined with --seed or --seed-manifest; seed the shared frontier separately".into());
    }
    if (frontier_seed_only || frontier_worker_only) && !remote_requested {
        return Err(
            "frontier seed/worker phases require the Overhauled coordinator options".into(),
        );
    }
    if frontier_seed_only && fabric_workers.is_some() {
        return Err("--frontier-seed-only does not start workers; omit --fabric-workers".into());
    }
    if seeds.is_empty() && !frontier_worker_only {
        return Err(
            "at least one --seed URL is required unless --frontier-worker-only is used".into(),
        );
    }
    let extractor_wasm = fs::read(&wasm_path)?;
    let crawler = Crawler::new(config.clone(), &extractor_wasm)?;
    if let Some(workers) = fabric_workers {
        if !(1..=128).contains(&workers) {
            return Err("--fabric-workers must be in 1..=128".into());
        }
        if workers > config.max_concurrency {
            return Err("--fabric-workers cannot exceed --concurrency; avoid leasing pages faster than this node can fetch them".into());
        }
    }
    if discover_registered_sources {
        let bootstrap = crawler
            .discover_registered_sources(manifest.as_ref().expect("manifest option was validated"))
            .await?;
        let discovered = bootstrap.seed_urls;
        let mut existing = seeds
            .iter()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        for seed in discovered {
            if existing.insert(seed.clone()) {
                seeds.push(seed);
            }
        }
        eprintln!(
            "Crawler bootstrap: endpoints={} endpoint_failures={} timed_out={} parse_errors={} candidates={} admitted={} rejected={} duplicates={}",
            bootstrap.endpoints_attempted,
            bootstrap.endpoint_failures,
            bootstrap.timed_out,
            bootstrap.parse_errors,
            bootstrap.candidates_seen,
            bootstrap.candidates_admitted,
            bootstrap.candidates_rejected,
            bootstrap.duplicates
        );
        if bootstrap.candidates_admitted == 0 {
            eprintln!(
                "Crawler bootstrap fallback: continuing with manifest and explicit CLI seeds only."
            );
        }
    }

    let frontier_seeds = seeds
        .iter()
        .map(|seed| crawler.normalize_seed_url(seed))
        .collect::<Result<Vec<_>, _>>()?;

    let remote_frontier = if remote_requested {
        let identity = fs::read(
            coordinator_identity
                .as_ref()
                .expect("validated remote config"),
        )?;
        let ca = fs::read(coordinator_ca.as_ref().expect("validated remote config"))?;
        Some(Arc::new(OverhauledCrawlFrontierClient::new(
            OverhauledCrawlFrontierConfig::new(
                coordinator_url.clone().expect("validated remote config"),
                worker_id.clone().expect("validated remote config"),
                tenant.clone().expect("validated remote config"),
                identity,
                ca,
                config.allowed_domains.clone(),
            )
            .with_limits(
                config.max_total_bytes,
                config.max_depth,
                config.max_links_per_page,
            ),
        )?))
    } else {
        None
    };

    if frontier_seed_only {
        let frontier = remote_frontier
            .as_ref()
            .expect("remote frontier was validated");
        frontier.enqueue_batch(&frontier_seeds, 0).await?;
        println!(
            "Frontier seeded: submitted={} coordinator={}",
            frontier_seeds.len(),
            coordinator_url.as_deref().unwrap_or_default()
        );
        return Ok(());
    }

    let selected_processor = if let Some(processor_path) = execute_wasm_path {
        let processor_wasm = fs::read(&processor_path)?;
        let processor = CrawlerDataExecutor::from_bytes(&processor_wasm, execution_fuel)?;
        let output_sink: Arc<dyn CrawlerExecutionOutputSink> =
            Arc::new(DirectoryOutputSink::new(&execution_output_dir)?);
        Some((
            CrawlerPageProcessor::new(processor, output_sink),
            processor_path,
        ))
    } else {
        None
    };

    let report = if remote_requested {
        let workers = fabric_workers.unwrap_or(config.max_concurrency);
        let frontier = remote_frontier
            .as_ref()
            .expect("remote frontier was validated")
            .clone();
        if !frontier_worker_only {
            frontier.enqueue_batch(&frontier_seeds, 0).await?;
        }
        let process_page_budget = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..workers {
            let worker = crawler.clone();
            let remote_frontier = frontier.clone();
            let page_budget = process_page_budget.clone();
            let id = worker_id.clone().expect("validated remote config");
            let process_page_limit = config.max_pages;
            let processor = selected_processor
                .as_ref()
                .map(|(processor, _)| processor.clone());
            tasks.spawn(async move {
                if let Some(processor) = processor {
                    worker
                        .crawl_with_fabric_processor_budget(
                            remote_frontier.as_ref(),
                            &id,
                            process_page_limit,
                            page_budget,
                            processor,
                        )
                        .await
                } else {
                    worker
                        .crawl_with_fabric_budget(
                            remote_frontier.as_ref(),
                            &id,
                            process_page_limit,
                            page_budget,
                        )
                        .await
                }
            });
        }
        let mut reports = Vec::with_capacity(workers);
        while let Some(joined) = tasks.join_next().await {
            reports.push(joined??);
        }
        merge_crawl_reports(reports)
    } else if let Some(workers) = fabric_workers {
        // The shared unique-URL ceiling is also the global page-attempt cap;
        // worker count cannot multiply the operator's --max-pages setting.
        let max_unique_urls = config.max_pages.clamp(1, 10_000);
        let fabric = CrawlerFabric::new(CrawlFabricConfig {
            allowed_domains: config.allowed_domains.clone(),
            max_pending: 4096.min(max_unique_urls),
            max_inflight: config.max_concurrency.min(128),
            max_unique_urls,
            max_depth: config.max_depth,
            max_links_per_page: config.max_links_per_page,
            per_domain_delay: config.per_domain_delay,
            max_total_bytes: config.max_total_bytes,
            ..CrawlFabricConfig::default()
        })?;
        fabric.enqueue_batch(&frontier_seeds, 0).await?;

        let process_page_budget = Arc::new(AtomicUsize::new(0));
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..workers {
            let worker = crawler.clone();
            let frontier = fabric.clone();
            let page_budget = process_page_budget.clone();
            let worker_id = format!("yukki-local-{index}");
            let process_page_limit = config.max_pages;
            let processor = selected_processor
                .as_ref()
                .map(|(processor, _)| processor.clone());
            tasks.spawn(async move {
                if let Some(processor) = processor {
                    worker
                        .crawl_with_fabric_processor_budget(
                            &frontier,
                            &worker_id,
                            process_page_limit,
                            page_budget,
                            processor,
                        )
                        .await
                } else {
                    worker
                        .crawl_with_fabric_budget(
                            &frontier,
                            &worker_id,
                            process_page_limit,
                            page_budget,
                        )
                        .await
                }
            });
        }
        let mut reports = Vec::with_capacity(workers);
        while let Some(joined) = tasks.join_next().await {
            reports.push(joined??);
        }
        let snapshot = fabric.snapshot().await;
        eprintln!(
            "Crawl frontier: tracked={} completed={} failed={} pending={} inflight={} bytes={}",
            snapshot.tracked_urls,
            snapshot.completed,
            snapshot.failed,
            snapshot.pending,
            snapshot.inflight,
            snapshot.downloaded_bytes
        );
        merge_crawl_reports(reports)
    } else if let Some((processor, _)) = selected_processor.as_ref() {
        crawler
            .crawl_with_processor_context(&seeds, processor.clone())
            .await?
    } else {
        crawler.crawl(&seeds).await?
    };

    if let Some((processor, processor_path)) = selected_processor.as_ref() {
        let executions = report
            .records
            .iter()
            .filter_map(|record| record.execution.as_ref())
            .collect::<Vec<_>>();
        let succeeded = executions
            .iter()
            .filter(|execution| execution.output_reference.is_some() && execution.error.is_none())
            .count();
        let failed = executions.len().saturating_sub(succeeded);
        println!(
            "Processor complete: sha256={} runs={} succeeded={} failed={} output_dir={}",
            processor.module_sha256(),
            executions.len(),
            succeeded,
            failed,
            execution_output_dir
        );
        eprintln!("Processor artifact: {}", processor_path.display());
    }

    let serialized = serde_json::to_vec_pretty(&report)?;
    fs::write(&output, serialized)?;

    println!(
        "Crawl complete: attempted={} succeeded={} failed={} bytes={} links={} output={}",
        report.metrics.pages_attempted,
        report.metrics.pages_succeeded,
        report.metrics.pages_failed,
        report.metrics.total_document_bytes,
        report.metrics.total_links,
        output
    );
    Ok(())
}
