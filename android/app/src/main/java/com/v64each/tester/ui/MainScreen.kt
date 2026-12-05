package com.v64each.tester.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Science
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.v64each.tester.MainViewModel
import com.v64each.tester.net.NetKind
import com.v64each.tester.net.StunResult
import com.v64each.tester.net.TestServerStatus
import com.v64each.tester.wire.PeerState
import com.v64each.tester.wire.PunchTimings

@Composable
fun MainScreen(vm: MainViewModel = viewModel()) {
    val st by vm.state.collectAsState()
    var tab by remember { mutableIntStateOf(0) }
    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(tab == 0, onClick = { tab = 0 }, icon = { Icon(Icons.Filled.Science, null) }, label = { Text("连通测试") })
                NavigationBarItem(tab == 1, onClick = { tab = 1 }, icon = { Icon(Icons.Filled.Wifi, null) }, label = { Text("v6e 打洞") })
                NavigationBarItem(tab == 2, onClick = { tab = 2 }, icon = { Icon(Icons.Filled.Speed, null) }, label = { Text("日志") })
            }
        }
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize()) {
            when (tab) {
                0 -> LabScreen(st, vm)
                1 -> PunchScreen(st, vm)
                else -> LogScreen(st, vm)
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Shared widgets
// ----------------------------------------------------------------------------

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp), colors = CardDefaults.cardColors()) {
        Column(Modifier.padding(12.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
private fun KeyValue(k: String, v: String, mono: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(k, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SelectionContainer { Text(v, style = if (mono) MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace) else MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium) }
    }
}

@Composable
private fun CopyButton(label: String, text: String, vm: MainViewModel) {
    IconButton(onClick = { vm.copyToClipboard(label, text) }) { Icon(Icons.Filled.ContentCopy, "复制") }
}

@Composable
private fun StatusDot(ok: Boolean) {
    val c = if (ok) Color(0xFF2E7D32) else Color(0xFFC62828)
    androidx.compose.foundation.layout.Box(Modifier.padding(end = 6.dp).height(10.dp).width(10.dp).background(c, androidx.compose.foundation.shape.CircleShape))
}

@Composable
private fun Badge(text: String, color: Color) {
    androidx.compose.foundation.layout.Box(
        Modifier.background(color.copy(alpha = 0.18f), androidx.compose.foundation.shape.RoundedCornerShape(6.dp)).padding(horizontal = 8.dp, vertical = 3.dp)
    ) { Text(text, color = color, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold) }
}

// ----------------------------------------------------------------------------
// Tab 1: 连通测试 (network base + Mode A)
// ----------------------------------------------------------------------------

@Composable
fun LabScreen(st: com.v64each.tester.UiState, vm: MainViewModel) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 12.dp)) {
        // ---- Status bar ----
        SectionCard("本机网络底座") {
            val cellular = st.net.kind == NetKind.CELLULAR
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Badge(
                    if (cellular) "4G/5G 蜂窝异网" else st.net.kindLabel,
                    if (cellular) Color(0xFF1565C0) else if (st.net.kind == NetKind.WIFI) Color(0xFFEF6C00) else Color(0xFF616161),
                )
                if (st.probing) CircularProgressIndicator(Modifier.height(16.dp).width(16.dp), strokeWidth = 2.dp)
                Spacer(Modifier.weight(1f))
                IconButton(onClick = { vm.refreshNetwork() }) { Icon(Icons.Filled.Refresh, "重新体检") }
            }
            if (st.net.usingWifiWarning) {
                Text("当前正使用 Wi-Fi，如需真测异网防火墙穿透请关闭 Wi-Fi 改用 4G/5G 数据流量", color = Color(0xFFEF6C00), style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 4.dp))
            }
            KeyValue("本地 IPv6", st.net.selected?.text ?: "无全局 IPv6", mono = true)
            KeyValue("网卡", st.net.selected?.interfaceName ?: "-")
            KeyValue("运营商", st.net.selected?.carrierHint ?: "-")
            KeyValue("地址类型", when { st.net.selected == null -> "-"; st.net.selected.temporary -> "临时 (Temporary)"; else -> "稳定 (Stable)" })
            st.stun?.let { s: StunResult ->
                Spacer(Modifier.height(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    StatusDot(s.portPreserved)
                    Text(if (s.portPreserved) "蜂窝端口保真 ✓（支持双向 SPI 打洞）" else if (s.ok) "端口被 NAT 改写" else "STUN 失败", fontWeight = FontWeight.Bold)
                }
                if (s.ok) {
                    KeyValue("STUN 观测", s.mappedEndpoint, mono = true)
                    KeyValue("STUN RTT", "%.1f ms".format(s.rttMs))
                } else KeyValue("错误", s.error)
            }
        }

        // ---- Mode A server ----
        SectionCard("测试服务端 (TCP6 + UDP6，供电脑回测)") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("开启本机测试服务", Modifier.weight(1f))
                Switch(checked = st.server.running, onCheckedChange = { vm.toggleTestServer() })
            }
            val srv: TestServerStatus = st.server
            if (srv.running) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(srv.endpoint, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                    CopyButton("测试地址", srv.endpoint, vm)
                }
                Text("电脑 PowerShell：${srv.tncCommand}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TextButton(onClick = { vm.copyToClipboard("TNC", srv.tncCommand) }) { Text("复制 PowerShell 命令") }
                KeyValue("TCP 握手次数", "${srv.tcpHits}")
                KeyValue("UDP 回声次数", "${srv.udpHits}")
                KeyValue("最近来访", srv.lastClient, mono = true)
                TextButton(onClick = { vm.refreshServerStatus() }) { Text("刷新计数") }
            } else {
                Text("开启后电脑端「连通测试 → 远程端点探测」填手机地址即可回连", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        // ---- Mode A client ----
        SectionCard("主动测电脑 (对接 v6lan test-server)") {
            OutlinedTextField(value = st.probeTarget, onValueChange = { vm.setProbeTarget(it) }, label = { Text("电脑测试地址 [2408:...]:端口") }, modifier = Modifier.fillMaxWidth(), singleLine = true, textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
            Spacer(Modifier.height(6.dp))
            Button(onClick = { vm.probeRemote() }, enabled = !st.probingRemote) {
                if (st.probingRemote) { CircularProgressIndicator(Modifier.height(16.dp).width(16.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)) }
                Text("TCP + UDP 测速 (10发)")
            }
            st.probeReport?.let { r ->
                Spacer(Modifier.height(8.dp))
                Text(r.verdict, fontWeight = FontWeight.Bold, color = if (r.tcpOk || r.udpReceived > 0) Color(0xFF2E7D32) else Color(0xFFC62828))
                Row(verticalAlignment = Alignment.CenterVertically) { StatusDot(r.tcpOk); Text("TCP ${if (r.tcpOk) "通 %.1fms".format(r.tcpRttMs) else "不通"}") }
                if (r.tcpError.isNotEmpty()) Text(r.tcpError, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (r.observedTcpEndpoint.isNotEmpty()) KeyValue("电脑观测到我方 TCP", r.observedTcpEndpoint, mono = true)
                KeyValue("UDP", "${r.udpReceived}/${r.udpSent}  丢包 %.0f%%".format(r.udpLossPct))
                KeyValue("RTT 最小/平均/最大", "%.1f / %.1f / %.1f ms".format(r.udpMinMs, r.udpAvgMs, r.udpMaxMs))
                KeyValue("抖动", "%.1f ms".format(r.udpJitterMs))
                if (r.observedUdpEndpoint.isNotEmpty()) KeyValue("电脑观测到我方 UDP", r.observedUdpEndpoint, mono = true)
                r.suggestions.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Tab 2: v6e 打洞 (Mode B)
// ----------------------------------------------------------------------------

@Composable
fun PunchScreen(st: com.v64each.tester.UiState, vm: MainViewModel) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 12.dp)) {
        if (st.vipSuggest.isNotBlank()) {
            SectionCard("房主建议你更换虚拟 IP") {
                Text("房主「${st.vipSuggestFrom}」建议你把本机虚拟 IP 改为 ${st.vipSuggest}。", fontWeight = FontWeight.Bold, color = Color(0xFFEF6C00))
                Text(st.vipSuggestReason, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { vm.applyVIPSuggestion() }) { Text("一键应用并同步房主") }
                    OutlinedButton(onClick = { vm.dismissVIPSuggestion() }) { Text("忽略") }
                }
            }
        }

        SectionCard("本机身份与 v6e://") {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = st.nickname, onValueChange = { vm.setNickname(it) }, label = { Text("昵称") }, modifier = Modifier.weight(2f), singleLine = true, enabled = !st.punchRunning)
                OutlinedTextField(value = st.vip, onValueChange = { vm.setVip(it) }, label = { Text("虚拟IP") }, modifier = Modifier.weight(1f), singleLine = true, enabled = !st.punchRunning, textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
            }
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.togglePunch() }, modifier = Modifier.weight(1f)) {
                    Text(if (st.punchRunning) "停止端监听" else "启动端监听 (UDP6 蜂窝绑定)")
                }
                OutlinedButton(onClick = { vm.resetIdentity() }) {
                    Text("重置身份")
                }
            }
            if (st.punchRunning) {
                Spacer(Modifier.height(8.dp))
                KeyValue("本机端点", st.localEndpoint, mono = true)
                Text("v6e:// 加入码（复制发给电脑端）", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SelectionContainer { Text(st.localJoinCode, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 13.sp, modifier = Modifier.weight(1f)) }
                    CopyButton("v6e 加入码", st.localJoinCode, vm)
                }
                Text("电脑：v6lan ui --dry-run → 联机大厅 → 粘贴此加入码", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        SectionCard("连接电脑端点") {
            OutlinedTextField(value = st.peerInput, onValueChange = { vm.setPeerInput(it) }, label = { Text("粘贴电脑端 v6e:// 加入码") }, modifier = Modifier.fillMaxWidth(), textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), minLines = 2, maxLines = 4)
            Spacer(Modifier.height(6.dp))
            Button(onClick = { vm.addPeer() }, enabled = st.punchRunning && st.peerInput.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
                Text("加入并开始 SPI 打洞")
            }
        }

        SectionCard(if (st.peers.any { it.vip.startsWith("10.") }) "节点状态（房主 / 其他队友）" else "节点状态") {
            if (st.peers.isEmpty()) {
                Text("尚未添加节点。只需与房主互换一次 v6e:// 加入码，其他队友会通过加密 PEX 自动相互发现并打洞。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            for (p in st.peers) PeerCard(p, st.pinging, vm)
        }

        SectionCard("全员互通测试") {
            Text("实测本机到每个节点的隧道连通性。三人以上房间必须保证任意两人都通，否则游戏里互相看不见。房主电脑点「全员互通测试」时也会自动向本机索取这一行数据。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.runMatrix() }, enabled = st.punchRunning && !st.matrixRunning && st.peers.isNotEmpty(), modifier = Modifier.weight(1f)) {
                    if (st.matrixRunning) { CircularProgressIndicator(Modifier.height(16.dp).width(16.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)) }
                    Text(if (st.matrixRunning) "测试中…" else "全员互通测试")
                }
                OutlinedButton(onClick = { vm.reportMatrixToHost() }, enabled = st.matrixRows.isNotEmpty() && st.punchRunning) { Text("上报房主") }
            }
            if (st.matrixRows.isEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text("尚未测试", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Spacer(Modifier.height(6.dp))
                val okN = st.matrixRows.count { it.ok }
                Text("本机 → 其他节点：$okN / ${st.matrixRows.size} 可达", fontWeight = FontWeight.Bold, color = if (okN == st.matrixRows.size) Color(0xFF2E7D32) else Color(0xFFC62828))
                for (r in st.matrixRows) {
                    val name = st.peers.firstOrNull { it.peerId == r.to }?.name ?: r.to.take(8)
                    val (txt, col) = when {
                        r.reason == "not_in_table" -> "未建会话（多半是虚拟 IP 冲突被跳过）" to Color(0xFFEF6C00)
                        r.ok -> "%.0f ms · 丢包 %.0f%%".format(r.rtt_ms, r.loss_pct) to Color(0xFF2E7D32)
                        else -> "不通 (${r.reason})" to Color(0xFFC62828)
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(name, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                        Text(txt, style = MaterialTheme.typography.bodySmall, color = col, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
    }
}

@Composable
private fun PeerCard(p: PeerState, pinging: Boolean, vm: MainViewModel) {
    val (label, color) = when (p.routeMode) {
        PunchTimings.MODE_DIRECT -> "直连 P2P" to Color(0xFF2E7D32)
        PunchTimings.MODE_PUNCHED -> "SPI 打洞直连" to Color(0xFF1565C0)
        PunchTimings.MODE_RELAYED -> "同房中继" to Color(0xFFEF6C00)
        PunchTimings.MODE_UNREACHABLE -> "120s 熔断" to Color(0xFFC62828)
        else -> "握手中 (450ms 脉冲)" to Color(0xFFEF6C00)
    }
    Card(Modifier.fillMaxWidth().padding(vertical = 4.dp), colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.08f))) {
        Column(Modifier.padding(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(p.name, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                if (p.role == "host") Badge("房主", Color(0xFF6A1B9A))
                Badge(label, color)
            }
            KeyValue("VIP", p.vip, mono = true)
            KeyValue("对端 Endpoint", p.endpoint, mono = true)
            if (p.roamed) KeyValue("漫游", "端点已变更 (roamed)", mono = false)
            KeyValue("RTT / 丢包", "%.1f ms / %.0f%%".format(p.rttMs, p.lossPct))
            KeyValue("Tx / Rx", "${p.txPkts} / ${p.rxPkts}")
            KeyValue("最近收到", if (p.lastSeenAgoMs < 0) "从未" else "${p.lastSeenAgoMs / 1000}s 前")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { vm.pingPeer(p.peerId) }, enabled = !pinging) { Text(if (pinging) "测速中…" else "向电脑测速 (5发)") }
                OutlinedButton(onClick = { vm.triggerPunch(p.peerId) }) { Text("重新打洞") }
                TextButton(onClick = { vm.removePeer(p.peerId) }) { Text("移除") }
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Tab 3: 实时日志
// ----------------------------------------------------------------------------

@Composable
fun LogScreen(st: com.v64each.tester.UiState, vm: MainViewModel) {
    val filters = listOf("ALL", "INFO", "WARN", "PUNCH", "PING")
    val lines = remember(st.logs, st.logFilter) {
        if (st.logFilter == "ALL") st.logs else st.logs.filter { it.level == st.logFilter || it.tag == st.logFilter }
    }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.padding(8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            filters.forEach { f ->
                FilterChip(selected = st.logFilter == f, onClick = { vm.setLogFilter(f) }, label = { Text(f) })
            }
            Spacer(Modifier.weight(1f))
            TextButton(onClick = { vm.clearLogs() }) { Text("清空") }
        }
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 8.dp), reverseLayout = true) {
            items(lines.reversed()) { l ->
                val c = when (l.level) { "WARN" -> Color(0xFFEF6C00); "ERROR" -> Color(0xFFC62828); "PUNCH" -> Color(0xFF1565C0); "PING" -> Color(0xFF6A1B9A); else -> MaterialTheme.colorScheme.onSurface }
                Text("${l.time} ${l.level.padEnd(5)} [${l.tag}] ${l.msg}", fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 13.sp, color = c)
            }
        }
    }
}
