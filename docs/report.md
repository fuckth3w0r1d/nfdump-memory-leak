# nfcapd IPFIX 模板解析器内存泄漏导致远程内存耗尽

## 概述

`nfcapd` 解析 IPFIX 模板集时，为每个模板记录分配一块 `sequenceTable` 堆内存。
当模板里含有带企业位（enterprise bit）的元素，而模板集在该元素的企业号之前就结束时，
解析函数直接 `return`，没有释放这块内存。

攻击者只要向采集端口发送一个 4120 字节的 UDP 数据报，就能让采集器泄漏 24 KiB 堆内存；
持续发送即可让 `nfcapd` 的常驻内存线性增长直至被 OOM 杀掉，采集中断。
不需要认证，不需要伪造源地址，不需要任何配置项。

漏洞同时存在于上游 master 与 Debian sid 打包的 `nfdump` 1.7.10-1，上游尚未修复。

| 项 | 内容 |
| --- | --- |
| 组件 | `nfcapd`，nfdump 项目的流采集器 |
| 类型 | CWE-401 内存泄漏，导致 CWE-400 远程资源耗尽（拒绝服务） |
| 位置 | `src/netflow/ipfix.c`，`Process_ipfix_template_add()` |
| 入口 | UDP 采集端口（默认 9995），无需认证 |
| 触发 | 单个 4120 字节 UDP 数据报 |
| 受影响 | nfdump 1.7.10-1（Debian sid）、上游 master（`56103e7c`） |
| 影响 | 采集器内存耗尽，流量采集与统计中断 |

## 漏洞根因

`Process_ipfix_template_add()` 先按字段数分配序列表，再逐个解析字段描述符。
分配之前的两处长度检查都在 `malloc` 之前返回，不会泄漏；
但循环内部处理企业位元素时还有一处长度检查，失败时直接返回，序列表就泄漏了：

```c
// src/netflow/ipfix.c (master)
sequence_t *sequenceTable = (sequence_t *)malloc((count + 4) * sizeof(sequence_t));
...
if (Enterprise) {
    size_required += 4;  // 每个企业元素额外需要 4 字节企业号
    if (size_left < size_required) {
        LogError(...);
        dbg_printf(...);
        return;                                     // <-- sequenceTable 未释放
    }
    ...
}
```

`sequenceTable` 正常情况下交给 `SetupSequencer()` 后由模板持有，会随模板一起释放；
这条错误返回路径在交接之前就退出了，内存再也不会被回收。

上游 master 的泄漏点在 `src/netflow/ipfix.c:909`（`malloc` 在 `:880`），
v1.7.10 在 `src/netflow/ipfix.c:878`（`malloc` 在 `:848`），两棵树逻辑相同。

同一个文件里还有第二处同类泄漏：`Process_ipfix_option_templates()` 在解析选项模板时，
同样存在带企业位的字段长度不足就 `return` 的路径，这次泄漏的是 `optionTemplate_t`
（master `src/netflow/ipfix.c:1115`，v1.7.10 `src/netflow/ipfix.c:1069`），
每次 72 字节（`sizeof(optionTemplate_t)`）。

## 利用分析

泄漏量由模板里的字段数决定，字段数上限是 `MAX_TEMPLATE_FIELDS`（1024）：

```
(count + 4) * sizeof(sequence_t) = (1024 + 4) * 24 = 24672 字节
```

触发报文只有一个 IPFIX 报文：

1. IPFIX 报文头：版本 10、报文长度、导出时间、序列号、观测域编号。
2. 模板集（Set ID = 2）：模板 ID 300，字段数 1024。
3. 1024 个字段描述符，前 1023 个是普通元素（类型 8，长度 4），最后一个的类型置上企业位
   （`0x8000 | 8`），模板集在该描述符之后立即结束，企业号缺失。

报文总长 4120 字节。此时 `size_left` 等于 4 × 1024，恰好满足分配前的长度检查；
解析到最后一个字段时 `size_required` 变成 4100，超出 `size_left`，解析函数提前返回，
序列表泄漏。

每个报文泄漏 24 KiB，相当于 6 倍流量放大。采集器在日志中会为每个报文打印
`Not enough data for template elements! required: 4100, left: 4096`，但不会中断处理，
泄漏持续累积。

## 验证

验证环境：Docker 容器内的 Debian sid，采集器使用官方发行版软件包 `nfdump` 1.7.10-1。

### 1. 采集器被 OOM killer 杀死

容器内存限制为 64 MB，采集器启动后持续发送触发报文，采集器被内核的 OOM killer 杀死：

```
=== nfcapd IPFIX template parser memory leak (CWE-401) ===
collector RSS before: 2580 kB
datagrams sent: 20000
nfcapd killed, container exit code 137 (137 = SIGKILL from the OOM killer)
```

复现：`sh poc/run.sh`。

### 2. 官方软件包上的内存增长

去掉内存限制后，常驻内存随报文数线性增长，没有任何收敛：

```
nfcapd RSS before: 2512 kB
nfcapd RSS after  100000 datagrams: 349596 kB
nfcapd RSS after  200000 datagrams: 648092 kB
nfcapd RSS after  300000 datagrams: 948592 kB
nfcapd RSS after  400000 datagrams: 1248200 kB
nfcapd RSS after  500000 datagrams: 1502144 kB
```

500000 个报文（合计约 2 GB 流量）已经把采集器推到 1.5 GB 内存；继续发送即可触发内存耗尽。

### 3. 泄漏位置的确认

把上游 master 源码用 `-fsanitize=address` 构建 `nfcapd`，发送 5 个触发报文后退出，
LeakSanitizer 给出确切的泄漏位置（这一步只为确认根因，复现漏洞本身不需要重新构建源码）：

```
Direct leak of 123360 byte(s) in 5 object(s) allocated from:
    #0 malloc
    #1 Process_ipfix_template_add /src/src/netflow/ipfix.c:880
    #2 Process_ipfix_templates      /src/src/netflow/ipfix.c:800
    #3 Process_IPFIX                /src/src/netflow/ipfix.c:2178
    #4 run                         /src/src/nfcapd/nfcapd.c:458
```

123360 / 5 = 24672 字节，与上面的计算一致。

## 影响

- 采集器内存被远程耗尽，进程被 OOM killer 终止，流量采集与统计全部中断。
- Debian 的 `nfdump@.service` 设置为 `Restart=no`，进程被杀后不会自动拉起，
  采集需要人工恢复。
- 攻击成本极低：单报文触发，无需认证，源地址可伪造，流量放大 6 倍。


## 修复建议

错误返回前释放已分配的内存，两处都要改：

```c
// Process_ipfix_template_add()
if (size_left < size_required) {
    LogError(...);
    free(sequenceTable);
    return;
}

// Process_ipfix_option_templates()
if (size_left < 4) {
    LogError(...);
    free(optionTemplate);
    return;
}
```

更稳妥的做法是让模板解析函数只返回错误码，由调用方统一释放临时对象，
避免今后新增的提前返回路径再次遗漏释放。

