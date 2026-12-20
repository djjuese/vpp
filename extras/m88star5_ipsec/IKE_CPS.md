# M88STAR5 双网关 IKEv2 建链实测

2026-12-20，基于 VPP `0586724eb` 和 strongSwan `fb51e8d2d` 进行优化。复现实测使用本目录所在版本的 VPP，配套 [strongSwan `15917d319`](https://github.com/djjuese/strongswan/commit/15917d3194a98dfdbb57b2d7d21e77bf158d081b)。

## 结果与口径

当前口径下，混合提案五轮平均 **101,929 CPS**，中位数 **103,166 CPS**。全栈国密在 SM3/SM4 走 CPU 时三轮平均 **93,017 CPS**；SM3/SM4 走硬件时三轮平均 **67,871 CPS**。

| 轮次 | 墙钟秒 | CPS | m68 / m97 扫描次数 |
|---|---:|---:|---:|
| verified1 | 0.989699 | 101,061 | 1 / 1 |
| verified2 | 0.981043 | 101,953 | 1 / 1 |
| verified3 | 0.984289 | 101,617 | 1 / 1 |
| verified4 | 0.975777 | 102,503 | 1 / 1 |
| verified5 | 0.986116 | 101,428 | 1 / 1 |

初次达标的五轮使用原有 TSSE 插件。audit1 为新增逐分片硬件校验后的复测。换用优化构建的 TSSE 后，final1–3 为 99,932、99,995 和 103,932 CPS。随后让 VICI 查询和环计数先并行完成，避免 VPP 在 API 写入尚未结束时就开始全表扫描，并缩短首次未装完时的复查间隔。上表为该调整后的连续五轮。所有版本的计时均覆盖双端完整装表确认。

每轮同时建立 100,020 条动态隧道，15 个分片各 6,668 条。发起端 m97 和应答端 m68 均完成初始化、插件自检和空表检查后，控制端用单调时钟从发送启动指令前计时，到收到两端 IKE 和装表确认后停止。用 100,020 除以这段墙钟时间，单条隧道只计一次。两端报文计数、硬件统计和退出清理在计时后核验，任一失败则整轮无效。该指标描述已启动网关的一批建链，未包含进程启动或销毁，未覆盖持续新增并删除、重协商、证书签名认证、ESP 过流或转发吞吐。

默认使用 PSK、IKE `aes128gcm16-prfsha256-sm2`、CHILD `sm4gcm16`、每隧道独立 TSi。SM2 密钥交换走 M88STAR5 HS4，IKE 小包的对称算法与 PRF 在 CPU 上运行。VPP 启用 DPDK cryptodev 和异步 ESP。保留 strongSwan Vendor ID，使对端接受私有提案。关闭 Vendor ID 的诊断轮只有 INIT，无 AUTH，未计入成绩。

每个网关的验收条件如下。

- 15 个分片各有 6,668 条 IKE_SA、零半开，达到对应的 live CHILD_SAs 计数。INIT 与 AUTH 各方向报文数逐分片匹配，invalid-spi 为零。每端环收发各 200,040 包，零丢包。
- 入向和出向异步 ESP SA 各 100,020，SM4-GCM 合计 200,040。两个方向各 100,020 条 PROTECT 策略分别覆盖不同且方向正确的 SA。以 VPP 实际遍历结果为准，保留 API 回复与错误检查。
- 每个分片自检后完成 6,668 次 kG 和 6,668 次 kP，每端加上自检得到 kG 100,035 和 kP 100,020。核对硬件模式、HS4 路径、进程退出码、异步错误和清理后零 SA、零 PROTECT。SPD 901 及其固定的四条 BYPASS 规则保留。

[逐轮双端数据](ike_cps_20261220.csv) 中每轮两行共享同一 CPS。children_s 和 confirmed_s 由远端单调时钟分别计量，前者含日志轮询延迟，后者包括状态检查。wall_s 来自控制端，包含远程启动与回报开销。mean_shard_lat_us 是各分片硬件统计的均值，max_shard_inflight 为单分片峰值。早期调参轮缺少完整校验，仅供定位。

## 硬件与瓶颈

硬件资料位于 `Roseland/m88star5-release/tsse_test_temp/dev-tools/doc`。参见 `100131_M88STAR5(N)_Datasheet_CN_Rev0_6_20241010.md` 的算法和硬件数据通路说明，以及 `TaskManager Micro Specification New.md` 第 3089–3103、3994–3997 行。ACC SM2 有四个物理引擎，VF 和分片共享物理资源。SM2 控制器能预取描述符，完成状态依赖输出 ACK 和引擎状态，状态积压会限制后续分发。必须同时检查硬件返回状态和结果标志。不能从 SM4 带宽推算每秒建链量。

已有独立测试 `/tmp/cps-work/hwfinal.{68,97}.out` 每端测量 480,000 对 kG+kP。m68 使用 1、2、4 个实例分别达到 52,785、101,622、210,785 对/秒，m97 为 50,927、95,560、210,084。该测试用 hybrid 轮询和 16 个线程，说明四实例具备余量。端到端压测采用 caller 轮询和并行 DH，以减少调度等待。保留 tssemgr 的 `--policy=0`，VF 01.7 留给 VPP，每端使用 15 个 charon 进程。

| 实验 | 完整建链 CPS | 观察 |
|---|---:|---|
| 恢复 Grok 工作区后，15 分片 | 30,589 | 主线程 API、回包队列和 CPU 争用突出 |
| 调整队列、预分配和轮询，8 分片 | 53,916 | 消除双向满队列等待 |
| 12 分片、2 个 VPP 工作线程 | 70,428 / 53,217 | 重复建链出现长尾 |
| 15 分片、1 个 VPP 工作线程、配对绑核 | 99,818 / 98,610 | 主机资源分配显著影响结果 |
| 调整并发与查询，连续五轮 | 103,512 平均 | 首次五轮过线，vf1–3 和 more1–2 |

同一阶段单轮对照为仅装 SA 105,100 CPS 和 fake-kernel 106,496 CPS，均被排除在目标判断之外。差距约 1.5% 和 2.9%，表明最终配置下单独削减装表成本的潜力有限。上表包含并行调整，不能将整段增益归因于单项优化。

- **收发和 CPU**。保留 Grok 的共享环路径，固定静态对端 MAC，按线程累计 RX，工作线程轮转处理 TX。使用一对 RX/TX 队列，描述符分别为 8,192 和 2,048。VPP 主核为 1，工作核为 2。m68 的 3–17 与 21–35 配成同物理核的 SMT 对，分配给 15 个分片。m97 也排除前三个物理核及其同核线程，再按分片分配。该配置针对建链测试，转发负载需另行测算。
- **API 和 SA**。压力测试中，VPP 主线程等 32 槽回包队列，接收线程发 keepalive 又等满的 8,192 槽请求队列。将测试回包深度设为 8,192，心跳改为非阻塞重试。API 每次连续处理同一繁忙队列最多八条，barrier-batch 为 128，批次受 250 微秒时间检查限制。启动时预留 210,000 项容量，合并同生命周期的 SA 运行时分配，完全清空后恢复顺序复用。每个 SA 仍使用独立的系统随机种子。
- **charon**。没有订阅者时跳过 VICI 日志格式化和首次订阅前的事件表加锁。缩小分片表、减少接收自旋。保留协议计数与内核错误。关机等待全部进程退出后复查 VPP。
- **全套国密**。使用 `--gm` 切换到 `sm4gcm16-prfsm3-sm2`。默认 `use_hw_sym = no`，SM3/SM4 在 CPU 上运行，三轮为 93,456、92,648 和 92,946 CPS。`--hw-sym` 将 IKE 阶段 SM3/SM4 卸载到 M88STAR5，三轮为 67,920、68,495 和 67,199 CPS，每分片 fallback 为 0。

## 在原实验室复现

限两台隔离的 IPv4 直连网关，m97 是发起端，m68 是应答端。使用专用 UDP/500、静态 MAC、无 NAT-T，压测关闭 DoS 防护和重协商。不要在业务网关上使用。两端已启动私有 VPP 且空闲时可直接运行压测命令。不要在已有 VPP 上重复初始化。

1. 构建机上保留三个独立构建树。VPP 使用 Release、原生指令和 LTO。两个 strongSwan 构建树使用相同的 configure 选项，普通版用于 VICI 和插件头文件，优化版用于 libstrongswan、libcharon 和 TSSE。优化版使用 `CFLAGS="-O3 -march=native -fno-semantic-interposition -flto=6 -DDEBUG_LEVEL=1 -Wno-error"` 和 `LDFLAGS="-flto=6"`。编译主机指令集须兼容两台网关。普通和优化版的配置选项如下。

```sh
--prefix=/usr --sysconfdir=/etc --libdir=/usr/lib64 --disable-openssl --disable-gmp \
--enable-tsse --enable-hmac --enable-aesni --enable-sha1 --enable-sha2 \
--enable-curve25519 --enable-gcm --enable-xcbc --enable-cmac --enable-swanctl \
--enable-vici --enable-load-tester --enable-counters --disable-kernel-netlink --disable-kernel-libipsec
```

2. 从本目录构建增量包，第四个参数须为新目录。脚本只构建，不安装。沿用实验室已有的 `/tmp/cps13`，要求 root 独占写权限，具备 bin/charon、load-tester、socket-default、sha2 及配套系统插件挂载点。将生成目录中 bin 和 vpp_plugins 的文件放入两端同名目录。另外把静态编译的 `ike-ctl` 放到两端 `/tmp/cps13/bin/ike-ctl`。压测通过 govici 读取 VICI，不再调用 `swanctl`。不要覆盖正在使用的库或宿主机挂载源。新版 TSSE 特意使用独立文件名 `libstrongswan-tsse.so.ike20`，脚本在私有挂载命名空间中优先加载该文件。

```sh
bash build_ike_lab.sh /tmp/cps-work/vpp /tmp/cps-gw /tmp/ike20/ss /tmp/new-ike-lab
python3 -m unittest test_bench_ike_install.py
sh ../../../strongswan/src/libstrongswan/plugins/tsse/tests/run.sh /tmp/ike20/ss
```

3. 仅在空闲且未运行 VPP、charon、无 wan0 的原网关初始化。确认大页、2 GiB 主堆、512 MiB statseg、共享内存余量（环约 291 MiB）、VFIO 和 tssemgr 已就绪。将 `INITIATOR` 和 `RESPONDER` 设为两端的管理地址，核对 `prepare_ike_install.sh` 中的 PCI、接口和 MAC。脚本读取现有 /etc/vpp/startup.conf，生成 /tmp/cps13/startup.ike20.conf，随后设置地址、SPD 和环。

```sh
ssh root@"$INITIATOR" bash -s -- initiator < prepare_ike_install.sh
ssh root@"$RESPONDER" bash -s -- responder < prepare_ike_install.sh
```

4. 在控制端逐轮执行。每轮结束后检查末行 valid、full_install、target_met。返回码为零表示结果有效，仍需检查目标字段。`--gm` 切换全套国密提案，对应 SM2 硬件与 SM3/SM4 CPU。`--gm --hw-sym` 将 IKE 阶段 SM3/SM4 卸载到硬件。`--shared`、`--no-spd`、`--fake-kernel` 仅用于诊断。

```sh
set -o pipefail
for i in 1 2 3 4 5; do
    python3 bench_ike_install.py --m97 "$INITIATOR" --m68 "$RESPONDER" --shards 15 --external --caller --paired \
        --first-cpu 3 --threads 10 --responders 7 --initiators 2 --limit 80 \
        --total 100020 --resp-base 41 --instances 4 --reply-poll-us 200 \
        --rx-spins 8 --timeout 20 | tee "ike-100k-$i.log" || break
done
```

如需恢复原实验环境，先确保测试进程已退出且安装计数归零，再于维护窗口停止私有 VPP，恢复实验目录中对应的 `.ike20.orig` 备份与原 startup.conf。环插件的备份位于 bin/ike_ring_plugin.so.ike20.orig。保留宿主机原有的 TSSE 绑定挂载和系统配置。
