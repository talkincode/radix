//! Simplified Chinese copy for Radix's English console message IDs.

pub(super) fn chinese(message: &str) -> &str {
    match message {
        "Workspace" => "日常运维",
        "Access control" => "接入控制",
        "Operations" => "系统管理",
        "Overview" => "接入概览",
        "Owners" => "持有人",
        "Devices" => "终端设备",
        "Sessions" => "会话记录",
        "Network" => "交换机与 AP",
        "Credentials" => "证书签发",
        "Policies" => "VLAN 策略",
        "Enforcement" => "吊销与断网",
        "Diagnostics" => "接入诊断",
        "Audit" => "操作审计",
        "System" => "系统状态",
        "Operators" => "管理员账号",
        "Operator settings" => "操作员设置",
        "Account" => "个人账户",
        "Console pages" => "管理台页面",
        "Console navigation" => "管理台导航",
        "Breadcrumb" => "页面路径",
        "Local management console" => "本地管理台",
        "Password update required" => "需修改密码",
        "Complete the password change before using other console pages." => {
            "完成密码修改后才能访问其他管理台页面。"
        }
        "Console" => "管理台",
        "Sign in" => "登录",
        "Sign out" => "退出",
        "Skip to content" => "跳至正文",
        "Menu" => "菜单",
        "Preferences" => "偏好设置",
        "Language" => "语言",
        "Theme" => "主题",
        "System theme" => "跟随系统",
        "Light" => "浅色",
        "Dark" => "深色",
        "Apply preferences" => "应用设置",
        "Admin" => "管理员",
        "Viewer" => "查看员",
        "Enter the access token issued for your local operator account." => {
            "请输入本地操作员账户的访问令牌。"
        }
        "Operator access token" => "操作员访问令牌",
        "Return to overview" => "回到概览",
        "That operator token could not sign in." => "无法使用该操作员令牌登录。",
        "Access overview" => "接入概览",
        "See recent access activity and investigate connection problems." => {
            "查看近期接入情况，排查设备连不上网的问题。"
        }
        "Find devices and check their last sign-in, certificates and assigned network." => {
            "按名称、类型或编号查找设备，核对证书、VLAN 和最近的接入记录。"
        }
        "Inspect accounting bindings and observations for individual grants." => {
            "按设备和接入点查看会话与地址记录。"
        }
        "Registered NAS endpoints and transport observations." => {
            "查看交换机和无线接入点的登记地址及通信记录。"
        }
        "Prepare enrollment and inspect certificate and issuer records." => {
            "发起登记流程，查看证书及签发者记录。"
        }
        "Inspect VLAN policy and revision history for an exact device." => {
            "选择终端设备，查看当前 VLAN 和历史版本。"
        }
        "Review revocations and check whether the affected sessions were disconnected." => {
            "查看撤销记录，核对受影响的会话是否已经断开。"
        }
        "Access diagnostics" => "接入诊断",
        "Find network access attempts by time and switch, even when the device has no IP address." => {
            "知道出问题的时间和交换机就能查，设备没有 IP 也可以。"
        }
        "Address history" => "IP 地址历史",
        "Find historical access records associated with an observed IP address or network." => {
            "按已记录的 IP 地址或网段查找历史接入记录。"
        }
        "Recorded operator actions and their outcomes." => "查看已记录的操作员行为及结果。",
        "Loaded listeners, TLS policy and host recovery." => {
            "查看已加载的监听器、TLS 策略和主机恢复信息。"
        }
        "Request failed" => "请求失败",
        "Review required" => "需要确认",
        "Completed" => "已完成",
        "Notice" => "提示",
        "Table" => "数据表",
        "Unknown" => "未知",
        "Device ID" => "设备编号",
        "Device" => "设备",
        "Status" => "状态",
        "Configured VLAN" => "配置 VLAN",
        "Open bindings" => "未结束会话",
        "No devices match this filter." => "没有匹配此筛选条件的设备。",
        "Device inventory" => "设备清单",
        "Owner disabled" => "所属账号已停用",
        "Awaiting credentials" => "等待签发证书",
        "Active" => "有效",
        "Disabled" => "已停用",
        "Unavailable" => "不可用",
        "Configured policy record" => "当前策略记录",
        "Certificate records" => "证书记录",
        "Revoked certificates" => "已撤销证书",
        "Open accounting bindings" => "未结束的会话记录",
        "View sessions" => "查看会话",
        "View policy" => "查看策略",
        "View credentials" => "查看凭据",
        "View enforcement" => "查看执行情况",
        "Device details" => "设备详情",
        "Policy and certificate records describe this exact device." => {
            "策略和证书均对应这台设备。"
        }
        "Device or NAS" => "设备名称、类型、编号或接入点",
        "Binding state" => "会话状态",
        "All bindings" => "全部状态",
        "Open" => "未收到结束记录",
        "Closed" => "已记录结束",
        "Admission transport" => "认证协议",
        "All transports" => "全部传输方式",
        "Viewing a selected trace" => "正在查看所选追踪记录",
        "Clear scope" => "清除筛选范围",
        "Filter" => "筛选",
        "Trace" => "记录编号",
        "Binding" => "会话状态",
        "Granted VLAN" => "下发 VLAN",
        "Grant time (UTC)" => "认证时间（UTC）",
        "No accounting bindings match this filter." => "没有符合条件的会话。",
        "Accounting bindings" => "会话记录",
        "Accounting" => "会话状态",
        "Granted policy" => "接入策略",
        "Credential recorded revoked" => "证书已撤销",
        "Yes" => "是",
        "No" => "否",
        "Binding closure (UTC)" => "结束时间（UTC）",
        "Observed range" => "观测地址段",
        "Source" => "来源",
        "First seen (UTC)" => "首次出现（UTC）",
        "Last seen (UTC)" => "最近出现（UTC）",
        "Expiry (UTC)" => "到期时间（UTC）",
        "This binding has no recorded address observations." => "本次会话暂无地址记录。",
        "Additional address observations exist for this binding." => "本次会话还有其他地址记录。",
        "View enforcement evidence" => "查看撤销与断网记录",
        "Session details" => "会话详情",
        "An accounting binding records the grant and observations reported by the NAS." => {
            "以下是本次认证分配的网络和接入设备上报的会话信息。"
        }
        "Address observations" => "地址记录",
        "Registration" => "登记状态",
        "Registered endpoints" => "登记地址",
        "Latest observation (UTC)" => "最近通信（UTC）",
        "No registered NAS records match this view." => "未找到已登记的交换机或接入点。",
        "Show all NAS" => "查看全部",
        "Exact NAS ID" => "交换机或接入点",
        "Find NAS" => "查询",
        "Network access servers" => "交换机与接入点",
        "Registration and observations are scoped to each NAS." => "按设备查看登记信息和通信记录。",
        "Enabled" => "已启用",
        "Endpoint" => "地址",
        "Purpose" => "用途",
        "Transport" => "通信协议",
        "No address endpoints are registered for this NAS." => "这台网络设备尚未登记通信地址。",
        "Additional endpoints are registered for this NAS." => "这台网络设备还有其他登记地址。",
        "NAS transport family" => "接入设备的 IP 版本",
        "No transport observations are recorded." => "没有传输观测记录。",
        "View NAS sessions" => "查看相关会话",
        "NAS details" => "网络设备详情",
        "Transport observations record activity on the Radix-to-NAS link." => {
            "通信记录反映 Radix 与这台接入设备之间的通信情况。"
        }
        "Observed transports" => "通信记录",
        "Registered devices" => "已登记设备",
        "Registered NAS" => "网络设备",
        "Queued revocations" => "待处理撤销",
        "Decision" => "认证结果",
        "Accepted" => "已准入",
        "Denied" => "已拒绝",
        "No admission decisions have been recorded." => "没有准入决策记录。",
        "Search access traces" => "查询接入追踪记录",
        "Admission decisions" | "Recent access records" => "近期接入记录",
        "Access records" => "接入记录",
        "Find a request" => "查找接入请求",
        "Time range" => "时间范围",
        "Last 15 minutes" => "最近 15 分钟",
        "Last hour" => "最近 1 小时",
        "Last 24 hours" => "最近 24 小时",
        "Custom time range" => "自定义时间",
        "Access result" => "接入结果",
        "All results" => "全部结果",
        "Only denied" => "仅看拒绝",
        "Time" => "时间",
        "Switch or access point" => "交换机或接入点",
        "Switch or access point (optional)" => "交换机或接入点（可选）",
        "All switches and APs" => "全部交换机和 AP",
        "Enter a valid switch or access point identifier." => "请输入有效的交换机或接入点标识。",
        "Session record" => "会话记录",
        "Record number" => "记录编号",
        "Decision code" => "结果代码",
        "Device profile updated" => "已更新设备资料",
        "Device name and type saved." => "已保存设备名称和类型。",
        "Queued certificate revocations" => "待执行证书撤销",
        "NAS session removal" => "接入设备上的会话清除情况",
        "IPv4 endpoint traffic" => "IPv4 端点流量",
        "IPv6 endpoint traffic" => "IPv6 端点流量",
        "Review enforcement evidence" => "核对断网状态",
        "Enforcement evidence" => "撤销与断网记录",
        "Recorded revocation and live enforcement are checked separately." => {
            "分别核对已记录的撤销和实时执行结果。"
        }
        "Open audit" => "查看全部操作",
        "Recent operator activity" => "近期操作记录",
        "Local audit trail." => "本地审计记录。",
        "Most recent recorded decision" => "最近一次已记录的决策",
        "Accepted decisions" => "准入决策数",
        "IP address or CIDR" => "IP 地址或 CIDR",
        "Results limit" => "结果上限",
        "Search traces" => "查询接入记录",
        "Trace search" => "按地址查询",
        "Use a single address or a network-aligned prefix." => {
            "输入单个地址或主机位全零的网络前缀。"
        }
        "Inner EAP TLS" => "内部 EAP TLS",
        "Outer RadSec TLS" => "外部 RadSec TLS",
        "Credential revoked" => "凭据已撤销",
        "No grants match these address observations." => "没有匹配这些地址观测的准入记录。",
        "Matching grants" => "匹配的准入记录",
        "All actions" => "全部操作",
        "Renewal unavailable" => "当前无法续期",
        "Renewal requires a valid certificate. Check the device status and contact an administrator to verify the device." => {
            "续期需要有效的旧证书。请查看设备当前状态，联系管理员核验设备身份。"
        }
        "Invitations are unavailable for this device. Check its current status above." => {
            "该设备当前无法创建邀请，请查看上方的处理建议。"
        }
        "No devices are eligible for enrollment or renewal." => "暂无可登记或续期的设备。",
        "Invitation created" => "已创建邀请",
        "Certificate issued" => "已签发证书",
        "Certificate renewed" => "已续签证书",
        "Device disabled" => "已停用设备",
        "Certificate revoked" => "已撤销证书",
        "Policy updated" => "已更新策略",
        "Policy rolled back" => "已回滚策略",
        "TLS policy approved" => "已批准 TLS 策略",
        "Action" => "操作",
        "Target" => "目标",
        "Records per page" => "每页条数",
        "Time zone" => "时区",
        "This device" => "本机时间",
        "Choose an end time at or after the start." => "结束时间不能早于开始时间。",
        "This local time does not occur. Check the time or use UTC." => {
            "这个本机时间不存在。请核对时间或改用 UTC。"
        }
        "This local time occurs twice. Use UTC to select the exact time." => {
            "这个本机时间对应两个时刻。请改用 UTC 指定确切时间。"
        }
        "From" => "开始时间",
        "Through" => "结束时间（含）",
        "Either bound is optional. The end includes the full selected minute." => {
            "起止时间可留空，结束时间包含所选整分钟。"
        }
        "Apply filters" => "应用筛选",
        "Reset filters" => "重置筛选",
        "Enter a valid time range. The start must be at or before the end." => {
            "请输入有效的时间范围。开始时间不能晚于结束时间。"
        }
        "Recorded at" => "记录时间",
        "Actor" => "执行者",
        "Detail" => "详情",
        "Operator events" => "操作记录",
        "No operator events match this view." => "没有符合条件的操作记录。",
        "Listener" => "监听器",
        "Bind addresses" => "监听地址",
        "Trust boundary" => "信任边界",
        "Mode" => "模式",
        "No listeners are configured." => "没有配置监听器。",
        "Listener configuration" => "监听器配置",
        "Loaded Radix configuration." => "Radix 当前加载的配置。",
        "No enrollment issuer loaded" => "未加载登记签发者",
        "Radix version" => "Radix 版本",
        "Local TLS approval required" => "需要本地 TLS 批准",
        "Recorded TLS approval revision" => "已记录的 TLS 批准修订",
        "Loaded enrollment issuer" => "已加载的登记签发者",
        "TLS and issuer state" => "TLS 和签发者状态",
        "Trust and signer changes are reviewed on the administrative host." => {
            "信任关系和签名者变更由管理主机审核。"
        }
        "Backup and recovery" => "备份与恢复",
        "Keep an independent management path and a protected local operator credential." => {
            "保留独立的管理路径和受保护的本地操作员凭据。"
        }
        "Check database integrity and compare backup freshness against independent revocation records." => {
            "检查数据库完整性，并用独立撤销记录确认备份的新旧程度。"
        }
        "After recovery, verify the effective revocations and policy revisions before resuming enrollment." => {
            "恢复后确认生效的撤销和策略修订，再恢复登记。"
        }
        "Certificate" => "证书",
        "Issuer" => "签发者",
        "Valid from" => "生效时间",
        "Expires" => "到期时间",
        "Recorded status" => "记录状态",
        "Revoked" => "已撤销",
        "Expired" => "已过期",
        "Not yet valid" => "尚未生效",
        "Expiring soon" => "即将过期",
        "Stored" => "已保存",
        "No certificates match this view." => "没有匹配的证书。",
        "Created" => "创建时间",
        "Redeemed" => "已使用",
        "Pending" => "待使用",
        "Renewal" => "续期",
        "First enrollment" => "首次登记",
        "No invitations match this view." => "没有匹配的邀请。",
        "Show credentials" => "查看证书",
        "Device certificates" => "设备证书",
        "Verified signing request digest (SHA-256)" => "已核对的签名请求摘要（SHA-256）",
        "Lifetime (seconds)" => "有效时长（秒）",
        "Review invitation" => "审核邀请",
        "Administrators can issue invitations." => "管理员可以签发邀请。",
        "The enrollment listener is disabled." => "登记监听器已停用。",
        "Prepare an invitation" => "创建设备登记邀请",
        "Verify the owner, exact device ID and signing request digest through a trusted channel." => {
            "请通过可信渠道核对设备所有者、设备编号和签名请求摘要。"
        }
        "Issuer lifecycle" => "签发者生命周期",
        "Manage trust files and restart on the administrative host." => {
            "在管理主机上管理信任文件并重启。"
        }
        "Add the replacement issuer and verify clients during trust overlap." => {
            "添加替代签发者，并在信任重叠期间验证客户端。"
        }
        "Switch the enrollment signer, then renew and test one device." => {
            "切换登记签名者，然后续期并测试一台设备。"
        }
        "Retire the old trust after migration. Recovery preserves existing revocations." => {
            "迁移后停用旧信任关系。恢复时保留已有撤销记录。"
        }
        "Enrollment invitations" => "登记邀请",
        "Read policy" => "查看策略",
        "Current policy" => "当前策略",
        "Enter the exact, case-sensitive device ID from trusted provisioning records." => {
            "请核对设备编号，注意区分大小写。"
        }
        "Revision" => "版本号",
        "New VLAN" => "新 VLAN",
        "Review change" => "确认变更内容",
        "Administrator access is required to change or roll back the policy." => {
            "变更或回滚策略需要管理员权限。"
        }
        "This VLAN is evaluated at full authentication. Existing sessions can retain their granted VLAN." => {
            "下次完整认证时使用此 VLAN。当前会话可能仍使用之前分配的 VLAN。"
        }
        "Current" => "当前",
        "Review rollback" => "确认回滚内容",
        "No prior policy revisions are recorded." => "没有历史策略修订。",
        "Revision history" => "历史版本",
        "A rollback records the restored VLAN under a new revision." => {
            "回滚会将恢复的 VLAN 记录为新的修订。"
        }
        "Local device status" => "本地设备状态",
        "Show evidence" => "查看记录",
        "Reason" => "原因",
        "Lost" => "遗失",
        "Compromised" => "已泄露",
        "Retired" => "已退役",
        "Exact device ID" => "设备编号",
        "Review revocation" => "确认撤销内容",
        "Device case" => "设备状态与操作",
        "Revocation durably denies new authentication for the exact device." => {
            "撤销会持续拒绝该设备的新认证。"
        }
        "Evidence" => "检查项",
        "Disconnect reply" => "断开请求响应",
        "No verified reply in this console" => "管理台中没有已验证的响应",
        "Requires independent NAS observation" => "需在交换机或接入点上核实",
        "Requires independent IPv4 probes" => "需实测 IPv4 连通性",
        "Requires independent IPv6 probes" => "需实测 IPv6 连通性",
        "Live enforcement evidence" => "断网核对记录",
        "Use the trusted NAS management path and endpoint probes to verify the outcome." => {
            "请在交换机或接入点上核对会话，并在终端实测网络连通性。"
        }
        "Operator" => "操作员",
        "Committed at" => "提交时间",
        "Committed" => "已提交",
        "No device disable transactions are recorded in this view." => "暂无设备停用记录。",
        "Revoked at" => "撤销时间",
        "Queued at" => "入队时间",
        "No retained record" => "没有保留记录",
        "No certificate revocations are recorded in this view." => "没有匹配的证书撤销记录。",
        "Local revocation commits" => "本地撤销记录",
        "Persisted device disable events." => "已持久化的设备停用事件。",
        "Certificate revocations" => "证书撤销",
        "Stored revocations and local queue records." => "已保存的撤销和本地队列记录。",
        "Show all" => "显示全部",
        "Expected revision" => "预期修订",
        "Proposed VLAN" => "拟设 VLAN",
        "Restore revision" => "恢复的修订",
        "Proposed revision" => "拟设修订",
        "Review policy rollback" => "审核策略回滚",
        "Review policy change" => "审核策略变更",
        "The policy is checked again at commit. A successful change applies on the next full authentication." => {
            "提交时会再次检查策略。变更成功后，在下一次完整认证时生效。"
        }
        "Apply rollback" => "执行回滚",
        "Apply policy change" => "应用策略变更",
        "Review renewal invitation" => "审核续期邀请",
        "Review enrollment invitation" => "审核登记邀请",
        "Verified signing request digest" => "已核对的签名请求摘要",
        "The device must present its current valid credential and the exact reviewed signing request." => {
            "设备必须提供当前有效凭据，以及与已审核内容完全一致的签名请求。"
        }
        "Only the exact reviewed signing request can redeem the invitation." => {
            "只有与已审核内容完全一致的签名请求可以兑换此邀请。"
        }
        "Issue invitation" => "签发邀请",
        "Review local revocation" => "审核本地撤销",
        "Revocation is permanent. The transaction denies future authentication. NAS removal and endpoint traffic require separate evidence." => {
            "撤销后无法恢复，设备将无法再次认证。请另行确认交换机上的会话是否清除、终端是否已断网。"
        }
        "Revoke device" => "撤销设备",
        "Cancel" => "取消",
        "Back to credentials" => "返回证书管理",
        "Back to overview" => "返回概览",
        "Back to devices" => "返回设备列表",
        "Back to sessions" => "返回会话",
        "Back to network" => "返回网络设备",
        "Back to policies" => "返回接入策略",
        "Back to enforcement" => "返回接入撤销",
        "Back to diagnostics" => "返回接入诊断",
        "Back to audit" => "返回审计",
        "Back to system" => "返回系统",
        "Back to operators" => "返回账户管理",
        "Back to account" => "返回个人账户",
        "Back to operator settings" => "返回操作员设置",
        "Result pages" => "结果分页",
        "Previous" => "上一页",
        "Next" => "下一页",
        "Invitation issued" => "邀请已签发",
        "Copy the token now and deliver it privately to the intended device. It is displayed in this response only." => {
            "请立即复制此令牌，并私下交付给目标设备。令牌仅在本次响应中显示。"
        }
        "Invitation token" => "邀请令牌",
        "Manage console operator accounts and their permissions." => {
            "管理登录控制台的操作员账户及其权限。"
        }
        "Manage your password and registered passkeys." => "管理密码及已登记的通行密钥。",
        "Sign in with your operator account." => "请使用操作员账户登录。",
        "Username" => "用户名",
        "Password" => "密码",
        "Use passkey" => "使用通行密钥",
        "Passkeys require a compatible browser and a secure connection." => {
            "通行密钥需要兼容的浏览器和安全连接。"
        }
        "Waiting for your passkey…" => "正在等待通行密钥…",
        "Could not refresh the sign-in page. Check your connection and try again." => {
            "登录页刷新失败，请检查网络后重试。"
        }
        "Sign-in page refreshed. Use your passkey again." => "登录页已刷新，请再次使用通行密钥。",
        "Passkey verification failed. Try again." => "通行密钥验证失败，请重试。",
        "The passkey request was canceled or timed out." => "通行密钥请求已取消或超时。",
        "Role" => "角色",
        "Access level" => "权限级别",
        "Additional permissions" => "附加权限",
        "Viewers may be granted diagnostics and audit. Operators may also be granted change permissions. Admins have full access and manage operator accounts." => {
            "查看员可获授诊断和审计权限。操作员还可获授变更权限。管理员拥有全部权限，并可管理操作员账户。"
        }
        "Search access diagnostics" => "执行接入诊断",
        "Read audit history" => "查看审计记录",
        "Change policies" => "修改策略",
        "Issue enrollment invitations" => "签发登记邀请",
        "Revoke device access" => "撤销设备接入",
        "Baseline read access" => "基础查看权限",
        "Full access" => "全部权限",
        "Use 3 to 64 letters, numbers, dots, underscores or hyphens. Start with a letter or number." => {
            "使用 3 至 64 个英文字母、数字、英文句点、下划线或连字符，以字母或数字开头。"
        }
        "Review your access and manage your sign-in credentials." => {
            "查看自己的权限，并管理登录凭据。"
        }
        "Access profile" => "权限配置",
        "An administrator manages your access level and permissions." => {
            "权限级别和具体权限由管理员管理。"
        }
        "Granted" => "已授予",
        "Not granted" => "未授予",
        "Issuing invitations requires the Issue enrollment invitations permission." => {
            "签发邀请需要“签发登记邀请”权限。"
        }
        "Policy changes and rollbacks require the Change policies permission." => {
            "修改和回滚策略均需要“修改策略”权限。"
        }
        "No operator accounts are available." => "没有可用的操作员账户。",
        "Operator accounts" => "操作员账户",
        "Review accounts before changing access. Access changes end existing sessions." => {
            "变更权限前请核对账户。变更权限会终止已有会话。"
        }
        "Create operator" => "创建操作员",
        "The operator changes the temporary password on first sign-in." => {
            "操作员首次登录时需要修改临时密码。"
        }
        "Temporary password" => "临时密码",
        "Confirm password" => "确认密码",
        "Password change required" => "必须修改密码",
        "Your account" => "你的账户",
        "Account status" => "账户状态",
        "Save access" => "保存权限",
        "Reset password" => "重置密码",
        "A password reset ends existing sessions and removes registered passkeys." => {
            "重置密码会终止已有会话并移除登记的通行密钥。"
        }
        "Change the temporary password to continue to the console." => {
            "请修改临时密码，再继续使用管理台。"
        }
        "Change password" => "修改密码",
        "Use at least 15 characters." => "至少使用 15 个字符。",
        "Save password" => "保存密码",
        "New password" => "新密码",
        "Current password" => "当前密码",
        "Passkey name" => "通行密钥名称",
        "Add passkey" => "添加通行密钥",
        "Passkey sign-in is disabled for this console." => "此管理台未启用通行密钥登录。",
        "No passkeys registered." => "没有登记的通行密钥。",
        "Passkeys" => "通行密钥",
        "Use your device screen lock or a security key to sign in. Confirm your password to add or remove a passkey." => {
            "使用设备屏幕锁或安全密钥登录。添加或移除通行密钥前，需要验证密码。"
        }
        "Remove passkey" => "移除通行密钥",
        "First operator created" => "已创建首位操作员",
        "Operator recovered" => "已恢复操作员账户",
        "Operator created" => "已创建操作员",
        "Operator access changed" => "已变更操作员权限",
        "Operator password reset" => "已重置操作员密码",
        "Operator password changed" => "已修改操作员密码",
        "Operator passkey added" => "已添加操作员通行密钥",
        "Operator passkey removed" => "已移除操作员通行密钥",
        "Operator signed in" => "操作员已登录",
        "No stored observations match this address or prefix." => {
            "没有与此地址或前缀匹配的已存观测记录。"
        }
        "Service" => "服务",
        "Key exchange mode" => "密钥交换模式",
        "Uses the configured RADIUS transports" => "使用已配置的 RADIUS 传输方式",
        "Management HTTPS" => "管理 HTTPS",
        "Enrollment HTTPS" => "登记 HTTPS",
        "Operator client CA" => "操作员客户端 CA",
        "Device trust bundle" => "设备信任库",
        "NAS client CA and pins" => "NAS 客户端 CA 和固定指纹",
        "RADIUS authentication" => "RADIUS 认证",
        "RADIUS accounting" => "RADIUS 计费",
        "Registered NAS sources" => "已登记的 NAS 来源",
        "Preferred" => "优先",
        "Required" => "必须",
        "Hybrid" => "混合",
        "Unsupported" => "不支持",
        "Unregistered" => "未登记",
        "Mismatched" => "不匹配",
        "No policy" => "没有匹配的策略",
        "Policy changed" => "策略已变更",
        "Invalid certificate" => "证书无效",
        "Invalid purpose" => "证书用途无效",
        "Untrusted" => "不受信任",
        "Tls failed" => "TLS 失败",
        "Tls incompatible" => "TLS 不兼容",
        "Tls state" => "TLS 状态无效",
        "Invalid serial" => "证书序列号无效",
        "Missing certificate" => "缺少证书",
        "Invalid request" => "请求无效",
        "Check the input and try again." => "请检查输入后重试。",
        "Access denied" => "访问被拒绝",
        "Sign in with an enabled operator account that has permission for this action." => {
            "请使用已启用且拥有此操作权限的操作员账户登录。"
        }
        "Record unavailable" => "记录不可用",
        "Return to the console and check the selected record." => "请回到管理台并核对所选记录。",
        "Review the current record" => "请核对当前记录",
        "The review expired or the record changed. Read the current state before confirming a new request." => {
            "审核已过期或记录已变更。确认新的请求前，请先查看当前状态。"
        }
        "Management temporarily unavailable" => "管理功能暂时不可用",
        "Check the current record and audit history before retrying any change." => {
            "重新提交变更前，请检查当前记录和审计历史。"
        }
        "Enter a valid IPv4 or IPv6 address or CIDR prefix." => {
            "请输入有效的 IPv4 或 IPv6 地址或 CIDR 前缀。"
        }
        "Policy revision committed. Existing sessions may retain earlier settings." => {
            "策略修订已提交。现有会话可能保留原设置。"
        }
        "Earlier VLAN restored as a new revision. Existing sessions may retain earlier settings." => {
            "原 VLAN 已恢复并记录为新的修订。现有会话可能保留原设置。"
        }
        "Revocation committed. Check independent NAS and endpoint evidence below." => {
            "接入权限已撤销。请在下方核对交换机上的会话和设备流量。"
        }
        "This device was already revoked." => "该设备的接入权限已撤销。",
        "Password requirements" => "密码要求",
        "Enter matching passwords with 15 to 128 characters, different from the username." => {
            "请输入两次一致、与用户名不同的密码，长度为 15 至 128 个字符。"
        }
        "Too many attempts" => "尝试次数过多",
        "Wait a minute and try again." => "请等待一分钟后重试。",
        "That username or credential could not sign in." => "无法使用该用户名或凭据登录。",
        "This sign-in form changed. Please sign in again." => "登录页已更新，请重新登录。",
        "Enter a valid IPv4 or IPv6 address or a network-aligned prefix." => {
            "请输入有效的 IPv4、IPv6 地址或主机位全零的网络前缀。"
        }
        "Browser console HTTPS" => "浏览器管理台 HTTPS",
        "Managed operator accounts" => "受管理的操作员账户",
        "Device name" => "设备名称",
        "Device type" => "设备类型",
        "Device name, type or ID" => "设备名称、类型或编号",
        "Unnamed device" => "未命名设备",
        "Type not set" => "未填写类型",
        "Registered" => "已登记",
        "Certificates" => "证书数量",
        "View certificates" => "查看证书",
        "Revocation and access status" => "撤销与断网",
        "Technical details and related pages" => "技术信息与关联页面",
        "Access history" => "历史接入记录",
        "Current status" => "当前状态",
        "Disable reason" => "停用原因",
        "Disabled on" => "停用时间",
        "Device setting" => "设备管理状态",
        "New authentication" => "再次认证",
        "Online now" => "当前在线状态",
        "Unconfirmed" => "未确认",
        "Checked" => "检查时间",
        "View all" => "查看全部",
        "Last expiry" => "最后一张证书到期于",
        "Last valid certificate expires" => "有效证书最晚到期于",
        "Valid / total certificates" => "有效证书 / 总数",
        "Expired certificates" => "已过期证书",
        "Needs attention" => "仅看待处理",
        "Device attention" => "处理范围",
        "Devices needing attention" => "待处理设备",
        "No enabled devices need attention." => "已启用设备暂无待处理项。",
        "Blocked by configuration" => "已禁止",
        "Requirements not met" => "条件不满足",
        "Cannot authenticate" => "无法通过",
        "Renew soon" => "可用，需续期",
        "Requirements met" => "本地条件满足",
        "Local checks passed" => "本地检查通过",
        "No certificate" => "尚无证书",
        "Missing access policy" => "未配置接入策略",
        "All certificates expired" => "证书全部过期",
        "All certificates revoked" => "证书全部撤销",
        "No valid certificate" => "没有有效证书",
        "Certificate not yet valid" => "证书尚未生效",
        "Missing certificate fingerprint" => "缺少证书指纹",
        "Certificates expiring" => "证书即将到期",
        "Valid" => "有效",
        "Certificate status" => "证书当前状态",
        "New access is disabled" => "已禁止新的接入",
        "Local policy and credentials are in order" => "策略和证书满足本地认证条件",
        "A certificate is due for renewal" => "请在到期前完成续期",
        "New authentication is blocked" => "当前无法通过认证",
        "Next step" => "处理建议",
        "This device was retired. Leave access disabled." => "设备已退役，保持停用即可。",
        "This device was retired. Check the switch for any remaining sessions." => {
            "设备已退役。仍有会话未收到结束记录，请在交换机上核实是否已断开。"
        }
        "Keep access disabled. Check for remaining sessions on the switch and confirm that traffic stopped." => {
            "保持停用，检查交换机上是否还有会话，并核实终端是否已断网。"
        }
        "Check the reason for disabling this device before considering any change." => {
            "请先核对停用原因。若为计划内停用，无需恢复接入。"
        }
        "Check the owner's account with the administrator before restoring access." => {
            "如需恢复接入，请先联系管理员核对所属账号。"
        }
        "Ask an administrator to assign a VLAN policy, then check the device certificates." => {
            "请管理员分配 VLAN 策略，再检查设备证书。"
        }
        "Verify the device and complete initial enrollment before connecting." => {
            "核对设备身份，完成首次登记并安装证书。"
        }
        "Check the revocation reason. Have an administrator verify the device before reissuing a certificate." => {
            "核查撤销原因。如需恢复，请管理员核验设备身份后重新签发证书。"
        }
        "Expired certificates cannot be renewed. Ask an administrator to verify the device and reissue a certificate." => {
            "过期证书不能直接续期。请管理员核验设备身份，重新签发并安装证书。"
        }
        "Check the device clock and retry after the certificate becomes valid." => {
            "检查终端时间，等证书生效后重试。"
        }
        "Have an administrator verify the certificate and complete its registration." => {
            "请管理员核验证书并补全登记信息。"
        }
        "Renew within seven days, before the last valid certificate expires." => {
            "有效证书将在 7 天内全部到期，请在到期前续期并安装新证书。"
        }
        "If access fails, check the certificate installed on the device and the latest switch records." => {
            "若仍无法接入，请核对终端使用的证书和交换机最近的认证记录。"
        }
        "No editable policy is available for this device." => "这台设备当前没有可编辑的策略。",
        "Past results do not confirm current access or connectivity." => {
            "历史记录无法确认设备当前是否在线。"
        }
        "Last successful authentication" => "上次认证通过",
        "Allowed at that time" => "当时允许接入",
        "Last confirmed admission" => "最近认证成功",
        "Last granted VLAN" => "下发 VLAN",
        "Latest recorded session" => "最近会话记录",
        "No confirmed admission has been recorded." => "暂无已确认的接入记录。",
        "No session start has been recorded." => "暂无会话开始记录。",
        "Open access record" => "查看接入记录",
        "Open session record" => "查看会话记录",
        "Session end recorded" => "已收到会话结束记录",
        "Session start recorded; end not recorded" => "已收到会话开始记录，暂无结束记录",
        "Admitted" => "允许接入",
        "Edit device name and type" => "编辑设备资料",
        "Save device details" => "保存设备资料",
        "e.g. Reception laptop" => "例如前台笔记本",
        "e.g. Laptop, printer, desk phone" => "例如笔记本、打印机、座机",
        "Network access" => "接入管理",
        "Policy and certificates" => "接入策略与证书",
        "Policy revision" => "策略版本",
        "Owner account" => "所属账号",
        "No end recorded" => "未收到结束记录",
        "End recorded" => "已收到结束记录",
        "No session record" => "无会话记录",
        "Session end" => "结束时间",
        "Admission time" => "认证时间",
        "Device overview" => "设备概况",
        "All switches" => "全部接入点",
        "Address records" => "地址记录",
        "Switch protocol" => "接入协议",
        "NAS" => "交换机或接入点",
        "Select a device" => "请选择设备",
        "All devices" => "全部设备",
        "Search devices" => "查找设备",
        "Choose a device to view its VLAN and revision history." => {
            "选择设备，查看 VLAN 和历史版本。"
        }
        "Find a device by name, type or ID, then select a match." => {
            "输入设备名称、类型或编号，选择匹配的设备。"
        }
        "Only the first 50 devices are suggested. Enter the exact ID or search the inventory for other devices." => {
            "仅提示前 50 台设备。其他设备可直接输入编号，或在设备清单中查找。"
        }
        "First seen" => "首次记录",
        "Last seen" => "最近记录",
        "Expiry" => "到期时间",
        "Accounting report" => "会话上报",
        "Latest contact" => "最近通信",
        "Recovery re-enrollment" => "过期恢复重签",
        "Allow recovery re-enrollment when all prior certificates have expired" => {
            "当设备旧证书已全部过期且未撤销时，允许恢复重签"
        }
        "Review recovery invitation" => "确认恢复重签邀请",
        "All prior certificates for this unrevoked device have expired. Only the exact reviewed signing request can redeem this recovery invitation." => {
            "该设备未撤销且全部旧证书已过期。仅经过核验的原始签名请求可兑换此恢复邀请。"
        }
        "Inventory provisioning" => "所有者与设备开通",
        "Provision owners and devices" => "开通所有者与终端设备",
        "Disabling an owner blocks future access without clearing existing revocations." => {
            "停用所有者将阻断其名下设备后续接入，同时保留已有撤销记录。"
        }
        "Owner ID" => "所有者编号",
        "Owner name" => "所有者名称",
        "Create owner" => "创建所有者",
        "Create an active owner before adding a device." => "请先创建有效所有者后再开通设备。",
        "Owner" => "所有者",
        "Initial VLAN" => "初始 VLAN",
        "Provision device" => "开通设备",
        "No owners are registered." => "暂无已登记的所有者。",
        "Owner created." => "已创建所有者。",
        "Owner enabled." => "已启用所有者。",
        "Owner disabled." => "已停用所有者。",
        "Device provisioned." => "已开通设备。",
        "Local operator bootstrapped" => "已初始化本地操作员",
        "Local operator created" => "已创建本地操作员",
        "Local operator rotated" => "已轮换本地操作员令牌",
        "Local operator updated" => "已更新本地操作员状态",
        "Owner created" => "已创建所有者",
        "Owner enabled" => "已启用所有者",
        "Owner deactivated" => "已停用所有者",
        "Step 1 — Generate an ECDSA P-256 key and CSR on the device" => {
            "第 1 步 — 在终端本地生成 ECDSA P-256 密钥与 CSR"
        }
        "The private key stays on the device. Only ECDSA P-256 (prime256v1) CSRs are accepted." => {
            "私钥始终留在终端本地；后端仅接受 ECDSA P-256 (prime256v1) 证书请求。"
        }
        "Step 2 — Paste the PEM CSR (or 64-hex DER SHA-256 digest)" => {
            "第 2 步 — 直接粘贴 PEM CSR 内容（或 64 位 DER SHA-256 摘要）"
        }
        "PEM CSRs are verified automatically for ECDSA P-256 and hashed in canonical DER form." => {
            "直接粘贴 PEM 即可，服务端会自动校验 ECDSA P-256 并按规范 DER 计算指纹，避免手算出错。"
        }
        "Warning: [enrollment].bind is loopback-only. External devices cannot reach /v1/enroll until bound to a reachable LAN or IPv6 address." => {
            "提示：当前 [enrollment].bind 仅绑定本机回环地址，外部终端无法连接 /v1/enroll，请改为可达的局域网或 IPv6 地址并重启。"
        }
        "Download CA certificate (ca.pem)" => "下载 CA 根证书（ca.pem）",
        "Step 3 — Run on the device to redeem certificate (DER -> PEM)" => {
            "第 3 步 — 在终端执行一键领证命令（自动完成 DER 转 PEM）"
        }
        "Wired 802.1X wpa_supplicant.conf template" => "有线 802.1X wpa_supplicant.conf 配置模板",
        "Issue enrollment certificate" => "立即签发接入证书 →",
        "Start recovery re-enrollment" => "发起过期恢复重签 →",
        "Host CLI commands for disconnect and evidence" => {
            "宿主机断网与观测录入 CLI 命令（复制执行）"
        }
        "Invalid certificate request (CSR)" => "证书请求（CSR）无效",
        "Back to owners" => "返回持有人列表",
        "Manage device owners, inspect their assigned devices, and control account status." => {
            "独立管理设备持有人、查看名下终端并控制账号启用状态。"
        }
        "Owner name or ID" => "持有人姓名或编号",
        "Registered owners" => "持有人列表",
        "One owner can hold multiple devices. Disabling an owner blocks future access for all of their devices." => {
            "一位持有人可名下挂多台终端设备；停用持有人将阻止其名下所有终端继续认证。"
        }
        "No owners match this filter." => "没有匹配的持有人。",
        "Add an owner" => "添加新持有人",
        "Create a person or account before assigning devices to them." => {
            "先创建持有人，即可在持有人详情或终端设备页为其分配终端。"
        }
        "Owner details" => "持有人详情",
        "Assigned devices" => "名下终端设备",
        "Disable owner" => "停用持有人",
        "Enable owner" => "启用持有人",
        "No devices are currently assigned to this owner." => "该持有人名下暂无终端设备。",
        "Add device for this owner" => "为该持有人登记新终端",
        "Manage owners" => "前往管理持有人",
        "Register a new device" => "登记新终端设备",
        "Assign the device to an active owner and choose its initial VLAN. Owners are managed separately under Owners." => {
            "为新终端选择当前持有人与初始 VLAN；如需新增或管理持有人请前往“持有人”菜单。"
        }
        "Reassign device to another owner" => "变更持有人（终端调拨）",
        "Reassigning automatically revokes the current owner's active certificates on this device and cancels unused enrollment links. Historical certificate ownership is preserved for audit." => {
            "调拨后系统会自动吊销原持有人在此终端上的全部有效证书，并作废未使用的领证链接；原证书历史归属完整保留用于审计。"
        }
        "New owner" => "新持有人",
        "Confirm reassignment" => "确认变更持有人",
        "Device reassigned. Previous owner's active certificates were revoked." => {
            "终端持有人已变更，原持有人的有效证书已自动吊销。"
        }
        "Device reassigned to the new owner." => "终端持有人已变更。",
        "Device reassigned" => "已变更终端持有人",
        "Self-service link" => "自助领证链接",
        "Recovery link" => "恢复领证链接",
        "Link validity" => "领证链接有效期",
        "15 minutes (recommended)" => "15 分钟（推荐）",
        "30 minutes" => "30 分钟",
        "1 hour" => "1 小时",
        "Create one-click enrollment link" => "一键生成领证链接",
        "Advanced: Pre-approve CSR digest (CLI / mTLS renewal)" => {
            "高级模式：预审 CSR 指纹（命令行 / mTLS 续签）"
        }
        "For mTLS certificate renewal or strict out-of-band CSR digest approval." => {
            "仅在 mTLS 续签或需要带外严格核验 CSR 指纹时使用；普通员工接入请直接用上方一键链接。"
        }
        "Issue a device certificate" => "为终端签发接入证书",
        "Send a one-time link to the device owner. Their browser generates the private key locally and downloads an installable .mobileconfig or .p12 package — no command line needed." => {
            "生成一次性领证链接发给持有人，对方在浏览器点一下即可本机生成私钥并下载双击可装的 .mobileconfig / .p12 证书包，无需任何命令行操作。"
        }
        "Enrollment mode" => "签发方式",
        "One-time self-service link (key generated on device)" => {
            "一次性自助领证链接（终端浏览器本地生成私钥）"
        }
        "All prior certificates for this device have expired. The one-time link lets the owner generate a fresh P-256 key in their browser and download an installer once." => {
            "该终端旧证书已全部过期。通过此一次性链接，持有人可在浏览器本地重新生成密钥并下载新证书包。"
        }
        "The one-time link lets the owner open a web page, generate a private key locally in their browser, and download an installable .mobileconfig or .p12 certificate package." => {
            "持有人打开此一次性链接后，浏览器会在本机生成私钥并自动完成领证，直接下载 .mobileconfig（macOS/iOS）或 .p12（Windows/Android）安装包。"
        }
        "Enrollment link ready" => "领证链接已生成",
        "Send this one-time link or QR code to the device owner. It is shown only once and expires automatically." => {
            "请将下方一次性链接或二维码发给设备持有人；该链接仅展示一次，过期或使用后自动失效。"
        }
        "One-click self-enrollment link (send to device owner)" => {
            "一次性自助领证链接（直接发给持有人）"
        }
        "Copy enrollment link" => "复制领证链接",
        "Copied!" => "已复制！",
        "Or scan with phone / tablet / laptop camera" => "或使用手机 / 平板扫码直接领证",
        "Headless Linux / Raspberry Pi: single-command enrollment" => {
            "无桌面 Linux / 树莓派终端：单条一键领证命令"
        }
        "Copy ca.pem to the device first, then run this single command — no CSR copy-paste needed." => {
            "先将 ca.pem 放到终端，再执行这一条命令即可自动本地生密钥并领证，无需来回复制 CSR。"
        }
        "Copy command" => "复制命令",
        "Reissue replacement enrollment link" => "重新补发领证链接 →",
        "Lost certificate? Revoke & reissue" => "证书遗失？作废旧证并补发 →",
        "Lost certificate or wiped device? Revoke old certificate & reissue" => {
            "证书遗失 / 重装系统？作废旧证书并补发新链接"
        }
        "Use this when the physical device is still with its owner, but the certificate file was lost or the OS was reinstalled. Old certificates are revoked immediately while keeping the device active, and a fresh one-time enrollment link is generated. If the physical device itself was stolen or lost, use Enforcement to disable it permanently." => {
            "适用于物理设备仍在持有人手中，但证书文件误删/未保存或系统重装的情况：立即吊销旧证书并保持设备启用，同时生成新的领证链接。若物理设备本身丢失或被盗，请前往“吊销与断网”永久停用设备。"
        }
        "Review revocation & replacement link" => "复核作废旧证并生成新链接",
        "Review certificate replacement" => "复核：作废旧证书并补发新链接",
        "Current usable certificates to revoke" => "本次将立即吊销的有效证书数",
        "All active certificates for this owner on this device will be revoked immediately (reason: lost) and queued for disconnect, while keeping the device active so the owner can enroll a new certificate using the one-time link. If the physical device was stolen or lost, cancel and revoke the device permanently under Enforcement instead." => {
            "确认后将立即永久吊销当前持有人在这台终端上的全部有效证书（原因：lost）并进入断网队列，同时保持终端启用，生成新的一次性自助领证链接。若物理设备本身遗失或被盗，请取消并改去“吊销与断网”永久停用设备。"
        }
        "Revoke old certificates & issue new link" => "确认作废旧证并生成新链接",
        "Previous certificates revoked" => "已自动吊销的旧证书数",
        "Credential replaced after loss" => "已作废旧证并补发领证链接",
        "Employee" => "员工",
        "Guest" => "访客",
        "Contractor" => "外包 / 驻场",
        "Service account" => "公共 / 哑终端",
        "All kinds" => "全部类型",
        "Owner kind" => "持有人类型",
        "Department" => "部门",
        "Contact" => "联系方式",
        "Account validity" => "账号有效期",
        "Account validity (optional for guests)" => "账号有效期（访客可选填）",
        "Keep current expiration" => "保持当前到期时间",
        "No expiration" => "长期有效（无到期）",
        "24 hours" => "24 小时",
        "3 days" => "3 天",
        "7 days" => "7 天",
        "30 days" => "30 天",
        "e.g. R&D / Finance" => "例如：研发部 / 财务部",
        "Phone, email, or extension" => "手机、邮箱或分机号",
        "Owner name, ID, or department" => "持有人姓名、编号或部门",
        "One owner can hold multiple devices. Disabling or expiring an owner blocks future access for all of their devices." => {
            "一位持有人可名下挂多台终端设备；停用或到期后，其名下所有终端均无法继续认证。"
        }
        "Create an employee, guest, contractor, or service account before assigning devices." => {
            "可创建员工、访客、外包或公共账号，并按需设置部门、联系方式和访客有效期。"
        }
        "Edit owner profile" => "编辑持有人档案",
        "Save profile" => "保存档案",
        "Owner profile saved." => "持有人档案已保存。",
        "Owner profile updated" => "已更新持有人档案",
        "Device provisioned" => "已开通设备",
        "Storage retention pruned" => "已执行存储留存清理",
        "Enforcement observation recorded" => "已记录执行观测证据",
        "External identity event applied" => "已应用外部身份事件",
        "Ack" => "已确认 (ACK)",
        "Nak" => "已拒绝 (NAK)",
        "Timeout" => "超时",
        "Removed" => "已移除",
        "Still present" => "仍在线",
        "Blocked" => "已阻断",
        "Reachable" => "仍可达",
        "Per-NAS VLAN overrides" => "按 NAS 覆盖 VLAN",
        "An override replaces the device VLAN only when this device authenticates through that NAS. Clearing it restores the device policy." => {
            "覆盖策略仅在该设备通过对应 NAS 认证时替换设备 VLAN。清除后恢复使用设备策略。"
        }
        "Effective VLAN on this NAS" => "该 NAS 上生效的 VLAN",
        "No NAS devices are registered." => "尚未注册任何 NAS 设备。",
        "Filter NAS by ID" => "按 ID 筛选 NAS",
        "Part of a NAS ID" => "NAS ID 的一部分",
        "Filter NAS" => "筛选 NAS",
        "Show all NAS devices" => "显示全部 NAS 设备",
        "No registered NAS devices match this filter." => "没有符合此筛选条件的已注册 NAS 设备。",
        "Only the first 100 matching NAS devices are listed. Narrow the NAS filter to reach others." => {
            "仅列出前 100 个符合条件的 NAS 设备。请缩小 NAS 筛选范围以查看其他设备。"
        }
        "Per-NAS override history" => "按 NAS 覆盖策略历史",
        "Recorded override revisions, newest first, 100 per page. Cleared revisions stay recorded." => {
            "已记录的覆盖策略版本，按从新到旧排列，每页 100 条。已清除的版本仍会保留记录。"
        }
        "Newer revisions" => "较新的版本",
        "Older revisions" => "较早的版本",
        "Per-NAS override history pages" => "按 NAS 覆盖策略历史分页",
        "Superseded" => "已被取代",
        "Cleared" => "已清除",
        "Only the first 100 registered NAS devices are listed." => {
            "仅列出前 100 个已注册的 NAS 设备。"
        }
        "Per-NAS override changes require the Change policies permission." => {
            "修改按 NAS 覆盖策略需要“修改策略”权限。"
        }
        "Override VLAN" => "覆盖 VLAN",
        "New override VLAN" => "新的覆盖 VLAN",
        "Review override" => "审核覆盖策略",
        "Review clear" => "审核清除",
        "Review restore" => "审核恢复",
        "Recorded override revisions, newest first, 100 per page. Cleared revisions stay recorded. Restoring an earlier revision records its VLAN under a new revision." => {
            "已记录的覆盖策略版本，按从新到旧排列，每页 100 条。已清除的版本仍会保留记录。恢复较早的版本会将其 VLAN 记录为新版本。"
        }
        "Review restoring an earlier per-NAS VLAN override" => "审核恢复较早的按 NAS 覆盖 VLAN",
        "Restore override revision" => "恢复覆盖策略版本",
        "Earlier per-NAS VLAN restored as a new revision. It applies on the next full authentication through that NAS." => {
            "较早的按 NAS VLAN 已作为新版本恢复，将在下次通过该 NAS 完整认证时生效。"
        }
        "Review per-NAS VLAN override" => "审核按 NAS 覆盖 VLAN",
        "Review clearing a per-NAS VLAN override" => "审核清除按 NAS 覆盖 VLAN",
        "Device policy VLAN" => "设备策略 VLAN",
        "Current override" => "当前覆盖策略",
        "Proposed override VLAN" => "拟设覆盖 VLAN",
        "None; the device policy applies" => "无；使用设备策略",
        "The override and its revision are checked again at commit. A successful change applies on the next full authentication through this NAS only." => {
            "提交时会再次核对覆盖策略及其版本。变更成功后，仅在下次通过该 NAS 完整认证时生效。"
        }
        "Apply override" => "应用覆盖策略",
        "Clear override" => "清除覆盖策略",
        "Per-NAS VLAN override committed. It applies on the next full authentication through that NAS." => {
            "按 NAS 覆盖 VLAN 已提交，将在下次通过该 NAS 完整认证时生效。"
        }
        "Per-NAS VLAN override cleared. That NAS falls back to the device policy on the next full authentication." => {
            "按 NAS 覆盖 VLAN 已清除，该 NAS 将在下次完整认证时恢复使用设备策略。"
        }
        other => other,
    }
}
