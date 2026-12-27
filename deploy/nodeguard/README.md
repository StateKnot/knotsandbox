# Nodeguard 主机安装与验真

这是现有 `deploy/cluster` 引导之后的宿主安装步骤，使用同一份固定 Kubespray 源码和官方 containerd/kubelet roles。需要已经完成基础安装、仍带 `sandbox.platform/unverified=true:NoSchedule` 的专用节点；集群中不能存在 RuntimeClass。它不会删除隔离 taint，也不会创建 RuntimeClass。

源码、协议和当前测试范围见 [docs/nodeguard.md](../../docs/nodeguard.md)。真实裸金属/Kata/CSI/云 fencing 认证尚未完成；当前 release 的 `enable` 会明确拒绝，因为没有可用于生产启用的云 fencing 完整路径。填写 PASS 报告不能解除该能力限制。

## 安装资料

在私有目录准备 nodeguard settings JSON，字段为：

```json
{
  "cluster_epoch": "<控制面当前 epoch UUID>",
  "certification_id": "<受审阅的认证引用>",
  "binary_file": "/absolute/path/sandbox-nodeguard-linux-amd64",
  "binary_sha256": "<已发布 CI 产物的 SHA256>",
  "nodeguard_server_ca_file": "/absolute/path/nodeguard-server-ca.pem",
  "controller_client_ca_file": "/absolute/path/controller-client-ca.pem",
  "nodes": {
    "<真实 Kata Node 名称>": {
      "node_uid": "<从当前 Kubernetes Node 取得的 UID>",
      "server_certificate_file": "/absolute/path/node-server.pem",
      "server_key_file": "/absolute/path/node-server-key.pem"
    }
  }
}
```

`nodes` 必须精确覆盖 Terraform 输出中的 Kata 池。使用发布流水线产生的 Linux amd64 ELF；安装前和复制到宿主后均校验 SHA256。这里没有占位二进制、临时下载地址或自建 CA 命令。

专用服务端 CA 仅签发 `<NodeUID>.nodeguard.sandbox.internal` 证书，必须带服务端用途且至少还有一天有效期；每节点独立密钥。控制器客户端 CA 必须与服务端 CA 不同，由组织受控 PKI 签发独立客户端用途证书。nodeguard 不接受统一 OIDC token 代替此 mTLS。私钥文件 0600，其余输入不可被 group/other 写入。

```bash
.local/cluster-venv/bin/python deploy/nodeguard/nodeguard.py plan \
  --deployment /absolute/private/bootstrap-deployment \
  --settings /absolute/private/nodeguard-settings.json \
  --out /absolute/private/guarded-deployment

.local/cluster-venv/bin/python deploy/nodeguard/nodeguard.py check \
  --plan /absolute/private/guarded-deployment

.local/cluster-venv/bin/python deploy/nodeguard/nodeguard.py install \
  --plan /absolute/private/guarded-deployment --execute
```

`plan` 只操作本地文件，拒绝覆盖已有计划；`check` 执行固定上游的 Ansible 语法检查，不连接主机；只有 `install --execute` 连接 inventory 已配置且验证 host key 的主机。它逐节点验证实际 Node UID、InternalIP、boot ID 和隔离状态，安装校验后的二进制与证书，以固定上游重写受控 handler/两个 kubelet endpoint，再从实际配置读取 QEMU/virtiofs 路径并计算七个文件摘要。

首次安装要求宿主已有 root 所有、组和其他用户均不可写的真实 `/opt` 目录。安装器把 Nodeguard 写入专属目录 `/opt/sandbox-nodeguard/`，目录和程序均为 `root:root`、`0700`。若首次安装中断，重试时已有程序须为单硬链接的普通文件，且匹配本次发行摘要。初始化 journal 和 systemd 启动使用同一文件。已登记节点沿用原 unit 和程序路径，目录迁移须走节点维护流程。

CRI runtime 前门为 `/run/sandbox-nodeguard/cri.sock`，image endpoint 仍直接使用 `/run/containerd/containerd.sock`。host profile 验证没有其他 runtime handler、默认系统 runc、显式 systemd cgroups、禁用 Kata VM cache/template/annotation，以及 kubelet 无旁路 endpoint。任何不匹配、符号链接二进制或额外 handler 都拒绝安装，需要按认证配置处理，不能忽略。

当前 CPU 节点登记只接受 Kata Go 4.2.0 标准 QEMU 来宾配置。`kernel` 必须为 `/opt/kata/share/kata-containers/vmlinux.container`，`image` 必须为 `/opt/kata/share/kata-containers/kata-containers.img`，`initrd` 应留空或省略。运行时与来宾代理的 `enable_debug`、来宾代理的 `debug_console_enabled` 必须显式为布尔值 `false`，`vm_cache_number` 必须为整数 `0`。调试内核、GPU 镜像和其他启动盘需要单独认证。

集群安装时由 `kata-files.yaml` 比对锁定归档成员。Nodeguard 安装器校验程序后、分发证书和启用 handler 前，会运行以下只读检查。可在隔离的目标节点上以 root 手工复验。命令不读取登记资料、不写账本、不连接 CRI，成功返回 0。

```sh
/opt/sandbox-nodeguard/sandbox-nodeguard --check-kata-guest
```

Nodeguard 要求 `/etc/kata-containers/configuration-qemu.toml` 与锁定版本的官方模板经 `deploy/cluster/configure-kata.py` 处理后的字节完全一致，手工调整格式也会被拒绝。内核和磁盘别名必须直接指向同目录的 `vmlinux-6.18.35-202` 和 `kata-ubuntu-resolute.image`。路径各级须由 root 拥有，目录和文件不可由组或其他用户写入。每次独立检查、初始化和服务启动都要读取并核对配置、内核和磁盘的长度与 SHA-256，需为约 295 MiB 的读取预留启动时间。检查失败时不会创建新的初始化标记。

服务持有 12 个文件描述符，覆盖目录、别名和原文件。每次托管 `RunPodSandbox` 在申请许可前、获得许可后和捕获运行体后复查文件身份及元数据，无需逐 Pod 重读整盘。发现变化或无法读取时，本进程停止转发新的托管启动。已取得许可的异常尝试按未知结果处理，系统 Pod 转发和清理路径仍保留。该检查不能消除外部特权进程在检查与 QEMU 打开文件之间修改路径的风险。运行期间禁止原地替换。

出现拒绝时先隔离节点，核对安装包、配置和权限，按维护流程恢复受信任版本。复验通过后重启 Nodeguard 并核对账本恢复结果。不要删除已有标记或重新初始化。已登记节点需要在升级时单独复核。升级 Kata 或修改硬化脚本时，须同步复核 `src/nodeguard/host/kata_guest.rs` 的版本、链接目标、长度和摘要，并重新进行真实来宾验收。

当前安装组合固定 Linux amd64、containerd 2.3.5 的 v4 配置、`/var/lib/containerd`、`/run/containerd` 和本地 Unix socket。生成器显式配置默认 `overlayfs`，并通过锁定上游模板生成以下 image handler 映射；collector 要求唯一的 `kata-qemu` 映射，拒绝缺失、旧拼写、其他平台或 snapshotter 冲突：

```toml
[plugins."io.containerd.cri.v1.images".runtime_platforms."kata-qemu"]
platform = "linux/amd64"
snapshotter = "overlayfs"
```

runtime handler 的 legacy `snapshotter` 可缺省、为空或同为 `overlayfs`；非空冲突拒绝。Kata 表仅接受类型、options 和该兼容字段，额外 `runtime_path`／`base_runtime_spec` 不能引入未认证 shim 或规格。额外 imports、动态插件目录、proxy plugins、stream processors、server／snapshotter 插件覆盖也不进入该档案。NRI 须显式为 `disable = true` 且无额外配置；生成器同时关闭它。配置 v4 与 `runtime_platforms` 的含义以 [固定 containerd 配置结构](https://github.com/containerd/containerd/blob/v2.3.5/internal/cri/config/config.go)为准，v4 server 插件覆盖见[实际服务端配置](https://github.com/containerd/containerd/blob/v2.3.5/cmd/containerd/server/config/config.go)，NRI 不能依赖缺省关闭，见[默认配置](https://github.com/containerd/containerd/blob/v2.3.5/internal/nri/config.go)。这只是受支持配置的准入，不能证明运行中 daemon 已加载它、实际 pull 平台或 unpack snapshotter 已正确绑定；后续原生读回、引用、GC 与硬限仍须独立验收。

采集从可信目录逐级打开，不跟随符号链接，拒绝 FIFO 和可由 group/other 修改的输入或祖先。配置上限 1 MiB，二进制上限 512 MiB；语义解析与 SHA256 使用同一次读取的字节，七份输入保留原 FD，发布前再检查内容元信息、路径和目录身份。输出目录须 root 所有、group/other 无权限且全部祖先可信，安装流程创建为 0700；三份文件通过目录 FD 排他写入为 0600 并 fsync，`enrollment.json` 最后发布。失败可能留下本次较早写出的 profile/config，节点继续隔离，按原部分安装流程复核；不自动删除或覆盖资料。该检查不承诺跨文件原子快照，后续 HostObserver 仍重新验证当前文件。

已有登记节点继续使用其原档案；采用本组合需走隔离、维护和重新认证流程，不能覆盖原 profile 或 journal。生产档案协议和 Rust HostProfile 字段保持不变；P1a 能解析 arm64 元数据不扩大当前安装器的 amd64 宿主支持范围。

nodeguard 每次进程启动／首次 journal 初始化时，沿原固定 containerd UDS 依次执行版本核对及 `Status(verbose=true)` 的 runtime 配置读回；只有与档案的 Kata ConfigPath、固定根目录／endpoint、默认 runc／两个 handler、Kata shim 类型与受支持安全选项相符，且原 sandbox／进程覆盖恢复通过后，才开放登记。Status 单次仍限 5 秒，独立 protobuf 解码上限 256 KiB、各 info 值 64 KiB；重复已解释 JSON 字段、缺失／冲突配置或错误均拒绝，不输出原始配置／提供方错误。CNI 尚未就绪的 `NetworkReady=false` 不阻断配置核对，`RuntimeReady=true` 也不证明 Kata shim／VM 能力。

这项读回遵循[固定版本 Status 实现](https://github.com/containerd/containerd/blob/v2.3.5/internal/cri/server/status.go)及[配置 JSON 结构](https://github.com/containerd/containerd/blob/v2.3.5/internal/cri/config/config.go)。它仅检查 runtime 配置子集；未解释的顶层设置不被认证，Status 不包含独立 images 配置／NRI 状态，也不持续检查配置漂移。此结果不能作为镜像准备、HIT／READY 或未来拉取许可；实际 pull 平台、namespace／snapshotter、原生引用／GC及硬限仍需独立验收。

CRI 与镜像观察现在复用固定 UDS 身份算法，但分别持有 binding。连接逐级核 root 所有、无 group／world-write 的目录，socket 正常 0660 可用；保留目录 FD／socket O_PATH 对象，经 procfd 连接后核 SO_PEERCRED uid=0、PID 与 start time。成功绑定后不接受换目录、socket 或观察到的 peer；冲突永久拒绝，后续健康 listener 不能自动恢复。CRI 随即沿原任务门停止新 CRI／CONTROL、取消纯读，已准入 mutation owner 继续原结算规则；不会清 SQLite coverage、生成终止证明或释放配额。每个 Bound binding 固定四个 pin FD，连接另有临时 FD，不能当作 daemon 硬预算。旧已连 FD 可能继续访问旧服务；不认证二进制、同 PID exec／FD 转交或持续配置不变。daemon 换代后须按既有隔离和证据流程处理，不删 journal 或绕过身份门。真实 Linux 重连及既有启动／镜像 mTLS 回归范围见[交付记录](../../research/runtime-peer-binding-delivery-20261016.md)。

首次初始化记录永久 marker 和 FULL-sync SQLite。只允许尚未登记的新节点；已有 marker/config 的节点拒绝重装，防止销毁旧实例证据。部分安装失败后保持隔离，先检查已修改的文件和 journal；不要自动删除 marker 或重建数据库。bootstrap 工具也会记录 guarded-plan 所有权，阻止原 `install/upgrade` 将 kubelet 悄悄改回直连运行时。当前不能对承载租户实例的节点做无损滚动替换。

## 登记与认证材料

每节点 `/etc/sandbox-nodeguard/enrollment.json` 会复制到计划目录 `artifacts/<node-name>.json`，包含精确 NodeBinding、云 account/region/instance ID、private IP、9444 和 certification ID；不含私钥。cloud account 的安装输入来自受控 IaC/settings，最终登记还必须用独立 Terraform 输出再次比对。

通过控制面的 `sandbox-admin enroll-node --apply` 进行正式登记；该入口执行实时 Kubernetes + mTLS 核对，返回受审计的登记回执。安装完成不等于登记完成。登记也不会清除节点 taint。需要的参数及部署数据库身份见该命令的 `--help`，不要手写 INSERT。

认证报告与独立 reviewed cluster settings 必须绑定以下字段：`certification_report_sha256`、`cluster_epoch`、`certification_id`、`nodeguard_binary_sha256`、`versions_lock_sha256`。后者是当前 `deploy/cluster/versions.lock.json` 原始字节摘要。报告严格字段如下：

- `protocol:1`、同名 certification/epoch/两个 release 摘要、带时区 `reviewed_at` / `expires_at`。
- `nodes`: 每项 `{node:NodeBinding,cloud_instance_id,private_ip}`，每个 Node UID、boot ID 和地址唯一。
- `checks`: 固定九项，每项 `{status:"PASS",evidence_sha256:"<审阅证据摘要>"}`。

九项是 `kata_process_coverage`、`cri_start_fencing`、`crash_recovery_unknown`、`workspace_single_writer`、`csi_late_publish_unmount`、`first_packet_network_isolation`、`node_boot_reenrollment`、`cloud_fence_prevents_revival`、`cloud_volume_detach_safety`。报告验证的是受审阅材料身份与完整性，不会从字段本身推导测试实际通过。

```bash
.local/cluster-venv/bin/python deploy/nodeguard/nodeguard.py verify-enrollment \
  --artifact /absolute/private/guarded-deployment/artifacts/kata-node.json \
  --receipt /absolute/private/enrollment-receipt.json \
  --terraform-output /absolute/private/verified-terraform-output.json \
  --cluster-settings /absolute/private/reviewed-cluster-settings.json \
  --certification-report /absolute/private/certification-report.json
```

该命令只校验报告/登记回执/原始文件摘要/精确节点身份，不宣称节点仍在线；上线前必须重新执行实时登记核验。当前 `enable` 接受同样参数并完成这些校验后，因缺少云 fencing release capability 而拒绝；输入里没有 `skip_verify`、`force` 或绕过开关。

验证命令：`.local/cluster-venv/bin/python -m unittest discover -s deploy/nodeguard/tests -v`。当前已完成离线配置/证书/证据负测、Ansible 语法和 Rust Linux nodeguard 测试；尚未执行任何公有云主机安装。

要复验安装路径，在装有 `deploy/cluster/requirements.lock.txt` 锁定依赖的一次性 Linux 容器中，以容器内 root 在仓库根目录运行 `python3 deploy/nodeguard/tests/binary_install_cli.py`。确保同一 Python 环境的 `ansible-playbook` 在 PATH 中。测试在临时文件树执行安装清单中的目录创建、复制、摘要检查和初始化任务，用测试程序核对 systemd 配置的启动路径。
