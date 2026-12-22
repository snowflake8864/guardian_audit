use std::pin::Pin;
use std::sync::Arc;
use std::future::Future;
use std::time::Duration;
use tonic::transport::Server;
use logging::{log_error, log_info,log_warn};
use common::manager::boot::BootManager;
use net_client::core::NetClient;
use crate::vigilixav_scanner::{VigilixAVConnectionPool, VigilixAVConnection};

/// 重启 vigilixav.service，并等待端口可用。
/// 仅在 vigilixav_enabled=true 时调用。
async fn restart_vigilixav_service() {
    log_info!("[VigilixAV] 正在重启 vigilixav.service...");
    let output = tokio::process::Command::new("systemctl")
        .args(["restart", "vigilixav.service"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => {
            log_info!("[VigilixAV] vigilixav.service 重启完成，等待守护进程就绪...");
        }
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            log_warn!(
                "[VigilixAV] systemctl restart vigilixav.service 失败 (exit={:?}): {}",
                o.status.code(), stderr.trim()
            );
        }
        Err(e) => {
            log_warn!("[VigilixAV] 无法执行 systemctl: {}", e);
        }
    }

    // 守护进程加载病毒库需要数秒，给一个上限的等待
    tokio::time::sleep(Duration::from_secs(2)).await;
}
use agent_local_svc::{
    AgentDataHub,
    ConfigServiceImpl, ProcessPolicyServiceImpl, PeripheralPolicyServiceImpl,
    IpPolicyServiceImpl, DataQueryServiceImpl, OutreachDetectServiceImpl,
    AgentStatusServiceImpl, AlertServiceImpl, LocalTaskServiceImpl,
    PolicyWatchServiceImpl, ProcessDefenseServiceImpl, PeripheralDefenseServiceImpl,
    AdmissionServiceImpl, BackendServiceImpl, PolicyQueryServiceImpl, ProcDiagServiceImpl,
    PortKnockServiceImpl, TokenServiceImpl,
};
use agent_local_svc::stub_handlers::{
    DirPolicyServiceImpl, ExtortPolicyServiceImpl, JumpServiceImpl,
    BackupServiceImpl, TrustDirServiceImpl, VirtualPortServiceImpl,
};

pub trait StartVirusScanGrpcService {
    fn start_virus_scan_grpc_service(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + '_>>;
}

/// 运维控制服务：通过 gRPC 请求 Agent 正常退出。
/// 调用需要口令校验；退出复用 main 的 SIGTERM 优雅流程。
pub struct DaemonControlServiceImpl;

#[tonic::async_trait]
impl grpc_gateway::daemon_control::daemon_control_service_server::DaemonControlService
    for DaemonControlServiceImpl
{
    async fn shutdown(
        &self,
        request: tonic::Request<grpc_gateway::daemon_control::ShutdownRequest>,
    ) -> Result<tonic::Response<grpc_gateway::common::SimpleResponse>, tonic::Status> {
        let peer = request
            .remote_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let password = request.into_inner().password;
        if !common::self_protect::verify(&password) {
            log_warn!("[gRPC] Shutdown 口令校验失败, peer={}", peer);
            // 口令空间很小（每天一个固定值），失败后稍作延迟，抬高远程枚举成本。
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Err(tonic::Status::unauthenticated("口令错误"));
        }

        log_info!("[gRPC] Shutdown 口令校验通过, peer={}, 300ms 后发送 SIGTERM 退出", peer);
        tokio::spawn(async {
            // 等响应写回客户端后再退出，避免客户端只看连接被断开。
            tokio::time::sleep(Duration::from_millis(300)).await;
            unsafe {
                libc::kill(libc::getpid(), libc::SIGTERM);
            }
        });

        Ok(tonic::Response::new(grpc_gateway::common::SimpleResponse {
            success: true,
            message: "shutting down".to_string(),
        }))
    }
}

pub struct VirusScanServiceImpl;

impl VirusScanServiceImpl {
    pub fn new() -> Self {
        Self
    }
}

impl StartVirusScanGrpcService for BootManager {
    fn start_virus_scan_grpc_service(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + '_>> {
        Box::pin(async move {
            let (grpc_enabled, grpc_dev_mode, grpc_addr, grpc_dev_addr, vigilixav_enabled, vigilixav_host, vigilixav_port, vigilixav_timeout_secs, vigilixav_pool_size, vigilixav_connection_type, vigilixav_socket_path) = {
                let cfg = config::net_info::NETINFO_CONFIG.lock().unwrap();
                (
                    cfg.grpc_enabled,
                    cfg.grpc_dev_mode,
                    cfg.grpc_addr.clone(),
                    cfg.grpc_dev_addr.clone(),
                    cfg.vigilixav_enabled,
                    cfg.vigilixav_host.clone(),
                    cfg.vigilixav_port,
                    cfg.vigilixav_timeout_secs,
                    cfg.vigilixav_pool_size,
                    cfg.vigilixav_connection_type.clone(),
                    cfg.vigilixav_socket_path.clone(),
                )
            };

            if !grpc_enabled {
                return Ok("gRPC 服务未启用".to_string());
            }

            let grpc_listen_addr = if grpc_dev_mode {
                grpc_dev_addr
            } else {
                grpc_addr
            };
            
            // 检查 VigilixAV 是否启用
            let scanner = if vigilixav_enabled {
                // 启动前先重启 vigilixav.service，确保 vigilixd 处于干净可用状态
                restart_vigilixav_service().await;

                let timeout = Duration::from_secs(vigilixav_timeout_secs);

                let connection = match vigilixav_connection_type.to_lowercase().as_str() {
                    "unix" | "socket" => {
                        log_info!("VigilixAV: 使用 Unix socket 连接, path={}", vigilixav_socket_path);
                        VigilixAVConnection::Unix { socket_path: vigilixav_socket_path.clone() }
                    }
                    _ => {
                        log_info!("VigilixAV: 使用 TCP socket 连接, host={}, port={}", vigilixav_host, vigilixav_port);
                        VigilixAVConnection::Tcp { host: vigilixav_host.clone(), port: vigilixav_port }
                    }
                };

                let quarantine_dir = "/opt/vigilixav/quarantine".to_string();
                let pool = Arc::new(VigilixAVConnectionPool::new(connection, timeout, vigilixav_pool_size, quarantine_dir.clone()));

                // 如果启用了 SQLite 隔离，自动迁移老 .meta 文件到 DB
                crate::vigilixav_scanner::migrate_meta_to_db(&quarantine_dir);

                // 首次 ping 可能因 vigilixd 还在加载病毒库而失败，重试多次（总计约 30s）
                let mut last_err = String::new();
                let mut connected = false;
                for attempt in 1..=10u32 {
                    match pool.ping().await {
                        Ok(_) => {
                            log_info!("VigilixAV 连接池创建成功，大小={} (尝试次数={})", vigilixav_pool_size, attempt);
                            connected = true;
                            break;
                        }
                        Err(e) => {
                            last_err = e.to_string();
                            log_warn!("[VigilixAV] ping 失败 (第 {} 次): {}，3 秒后重试", attempt, last_err);
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                    }
                }
                if connected { Some(pool) } else {
                    log_warn!("VigilixAV 连接失败: {}，病毒扫描功能不可用", last_err);
                    None
                }
            } else {
                log_warn!("VigilixAV 未启用，病毒扫描功能不可用");
                None
            };
            
            let base_url = self.get_base_url();
            let vuln_base_url = base_url.clone();
            let net_client = match NetClient::new(Some(base_url.clone()), true) {
                Ok(client) => client,
                Err(e) => {
                    log_error!("创建 NetClient 失败: {}", e);
                    return Err(format!("创建 NetClient 失败: {}", e));
                }
            };

            let task_mgr = Arc::new(crate::ScanTaskManager::new(
                Arc::new(net_client),
                base_url,
                scanner,
                Some(self.clone()),
            ));

            let grpc_service = crate::VirusScanGrpcService::new(task_mgr);

            // Shared data hub for all local gRPC services
            let data_hub = Arc::new(AgentDataHub::new());
            let pattern_mgr = self.pattern_mgr();

            let addr: std::net::SocketAddr = match grpc_listen_addr.parse() {
                Ok(a) => a,
                Err(e) => {
                    log_error!("地址解析失败: {}", e);
                    return Err(format!("地址解析失败: {}", e));
                }
            };

            log_info!("病毒扫描 gRPC 服务正在启动: {}", addr);

            // 读取 gRPC 子服务开关（一次性读取，避免反复 lock）
            let (grpc_svc, jump_enabled_cfg, admission_enabled_cfg) = {
                let cfg = config::net_info::NETINFO_CONFIG.lock().unwrap();
                (cfg.grpc_svc.clone(), cfg.jump.enabled, cfg.admission.enabled)
            };

            // 链式注册：先从 Server 转到 Router（通过第一个 add_service），然后条件追加
            // AlertService + BackendService 始终注册作为 Router 的锚点
            let mut builder = Server::builder()
                .http2_keepalive_interval(Some(Duration::from_secs(30)))
                .http2_keepalive_timeout(Some(Duration::from_secs(15)))
                .add_service(grpc_gateway::alert::alert_service_server::AlertServiceServer::new(
                    AlertServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::daemon_control::daemon_control_service_server::DaemonControlServiceServer::new(
                    DaemonControlServiceImpl))
                .add_service(grpc_gateway::backend::backend_service_server::BackendServiceServer::new(
                    BackendServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::policy_watch::policy_watch_service_server::PolicyWatchServiceServer::new(
                    PolicyWatchServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::policy_query::policy_query_service_server::PolicyQueryServiceServer::new(
                    PolicyQueryServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::proc_diag::proc_diag_service_server::ProcDiagServiceServer::new(
                    ProcDiagServiceImpl))
                .add_service(grpc_gateway::token::token_service_server::TokenServiceServer::new(
                    TokenServiceImpl));

            // [GRPC] VIRUS_SCAN && [VIGILIXAV] ENABLED
            if grpc_svc.virus_scan && vigilixav_enabled {
                builder = builder.add_service(
                    grpc_gateway::virus_scan::virus_scan_service_server::VirusScanServiceServer::new(grpc_service));
                log_info!("[gRPC] VirusScanService 已注册");
            } else {
                log_info!("[gRPC] VirusScanService 跳过（VIRUS_SCAN={}, VIGILIXAV={}）", grpc_svc.virus_scan, vigilixav_enabled);
            }

            // [GRPC] VULN_SCAN
            if grpc_svc.vuln_scan {
                builder = builder.add_service(
                    grpc_gateway::vuln_scan::vuln_scan_service_server::VulnScanServiceServer::new(
                        crate::VulnScanGrpcService::new(self.clone(), vuln_base_url)));
                log_info!("[gRPC] VulnScanService 已注册");
            } else {
                log_info!("[gRPC] VulnScanService 跳过（VULN_SCAN=0）");
            }

            // [GRPC] AGENT_STATUS
            if grpc_svc.agent_status {
                builder = builder.add_service(
                    grpc_gateway::agent_status::agent_status_service_server::AgentStatusServiceServer::new(
                        AgentStatusServiceImpl { data_hub: data_hub.clone() }));
            }

            // [GRPC] CONFIG
            if grpc_svc.config {
                builder = builder.add_service(
                    grpc_gateway::config::config_service_server::ConfigServiceServer::new(
                        ConfigServiceImpl { data_hub: data_hub.clone() }));
            }

            // [GRPC] TASK
            if grpc_svc.task {
                builder = builder.add_service(
                    grpc_gateway::task_local::local_task_service_server::LocalTaskServiceServer::new(
                        LocalTaskServiceImpl { data_hub: data_hub.clone() }));
            }

            // [GRPC] POLICY — 进程 + 外设 + IP 策略
            if grpc_svc.policy {
                builder = builder
                    .add_service(grpc_gateway::process_policy::process_policy_service_server::ProcessPolicyServiceServer::new(
                        ProcessPolicyServiceImpl { data_hub: data_hub.clone() }))
                    .add_service(grpc_gateway::peripheral_policy::peripheral_policy_service_server::PeripheralPolicyServiceServer::new(
                        PeripheralPolicyServiceImpl { data_hub: data_hub.clone() }))
                    .add_service(grpc_gateway::ip_policy::ip_policy_service_server::IpPolicyServiceServer::new(
                        IpPolicyServiceImpl { data_hub: data_hub.clone() }));
                log_info!("[gRPC] PolicyServices 已注册");
            }

            // [GRPC] DATA_QUERY
            if grpc_svc.data_query {
                builder = builder.add_service(
                    grpc_gateway::data_query::data_query_service_server::DataQueryServiceServer::new(
                        DataQueryServiceImpl { data_hub: data_hub.clone() }));
            }

            // OutreachDetect — 始终注册
            builder = builder.add_service(
                grpc_gateway::outreach_detect::outreach_detect_service_server::OutreachDetectServiceServer::new(
                    OutreachDetectServiceImpl { data_hub: data_hub.clone() }));

            // [GRPC] PORT_KNOCK — 单包敲门中继
            if grpc_svc.port_knock {
                builder = builder.add_service(
                    grpc_gateway::port_knock::port_knock_service_server::PortKnockServiceServer::new(
                        PortKnockServiceImpl { data_hub: data_hub.clone() }));
                log_info!("[gRPC] PortKnockService 已注册");
            } else {
                log_info!("[gRPC] PortKnockService 跳过（GRPC.PORT_KNOCK=0）");
            }

            // Stub services（始终注册）
            builder = builder
                .add_service(grpc_gateway::dir_policy::dir_policy_service_server::DirPolicyServiceServer::new(
                    DirPolicyServiceImpl { data_hub: data_hub.clone(), pattern_mgr: pattern_mgr.clone() }))
                .add_service(grpc_gateway::extort_policy::extort_policy_service_server::ExtortPolicyServiceServer::new(
                    ExtortPolicyServiceImpl { data_hub: data_hub.clone(), pattern_mgr: pattern_mgr.clone() }));

            // [GRPC] JUMP && [JUMP] ENABLED  ← 跨段依赖
            if grpc_svc.jump && jump_enabled_cfg {
                builder = builder.add_service(
                    grpc_gateway::jump::jump_service_server::JumpServiceServer::new(
                        JumpServiceImpl { data_hub: data_hub.clone() }));
                log_info!("[gRPC] JumpService 已注册");
            } else {
                log_info!("[gRPC] JumpService 跳过（GRPC.JUMP={}, JUMP.ENABLED={}）", grpc_svc.jump, jump_enabled_cfg);
            }

            // [GRPC] BACKUP
            if grpc_svc.backup {
                builder = builder.add_service(
                    grpc_gateway::backup::backup_service_server::BackupServiceServer::new(
                        BackupServiceImpl { data_hub: data_hub.clone() }));
            }

            // TrustDir / VirtualPort / ProtectionMode — 始终注册
            builder = builder
                .add_service(grpc_gateway::trust_dir::trust_dir_service_server::TrustDirServiceServer::new(
                    TrustDirServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::virtual_port::virtual_port_service_server::VirtualPortServiceServer::new(
                    VirtualPortServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::protection_mode::process_defense_service_server::ProcessDefenseServiceServer::new(
                    ProcessDefenseServiceImpl { data_hub: data_hub.clone() }))
                .add_service(grpc_gateway::protection_mode::peripheral_defense_service_server::PeripheralDefenseServiceServer::new(
                    PeripheralDefenseServiceImpl { data_hub: data_hub.clone() }));

            // [ADMISSION] ENABLED
            if admission_enabled_cfg {
                builder = builder.add_service(
                    grpc_gateway::admission::admission_service_server::AdmissionServiceServer::new(
                        AdmissionServiceImpl { data_hub: data_hub.clone() }));
                log_info!("[gRPC] AdmissionService 已注册");
            } else {
                log_info!("[gRPC] AdmissionService 跳过（ADMISSION.ENABLED=0）");
            }

                // ============================================================
                builder.serve(addr)
                .await
                .map_err(|e| {
                    log_error!("病毒扫描 gRPC 服务错误: {}", e);
                    format!("病毒扫描 gRPC 服务错误: {}", e)
                })?;

            Ok("病毒扫描 gRPC 服务已停止".to_string())
        })
    }
}
