package com.qingfeng.luoying.account.data

import com.qingfeng.luoying.account.data.game.MapJoinHashes
import com.qingfeng.luoying.account.data.game.PackageLevelHash
import com.qingfeng.luoying.account.model.ServerType
import java.time.LocalDate

/**
 * 进图协议参数的运行时构造点。
 *
 * version/key/UA build 由 status.json + get_latest_build_version 实时拉取；
 * 地图短哈希由导入安装包算表 / 服务端 checkpoint 实时构造；
 * SV/CV 与 NetVersion 尾五项无服务端活取源：运行时值（导入包/抓包/设置）与
 * 静态回退表按日期规则二选一（见 [preferStaticFallback]），用静态表时须标明回退。
 */
object JoinProtocolDefaults {
    /** 遇境 level_id 由场景名 FNV-1a32 运行时构造，不写死数值。 */
    val HOME_LEVEL_ID: Long get() = PackageLevelHash.levelId("CandleSpace")

    /** 协议值来源标记：运行时提供值，或静态回退表。 */
    enum class ProtocolValueSource { RUNTIME, STATIC_FALLBACK }

    /**
     * SV/CV/NetVersion 尾五项静态回退表（按服别绑定最新安装包版本）。
     *
     * [tableDate] 为本表定版日期。日期规则（2026-12-12 用户令）：
     * 表日期在今天之前 → 优先使用静态表；表日期为今天及以后 → 运行时值优先，
     * 运行时缺失/无效才回退静态表。
     */
    data class StaticProtocolFallback(
        val serverVersion: Int,
        val clientVersion: Int,
        val netVersionTail: IntArray,
        /** 绑定安装包版本，如 "0.17.0.431999"。 */
        val packageVersion: String,
        val tableDate: LocalDate,
        /** 来源证据说明。 */
        val sourceNote: String,
    ) {
        fun tailCopy(): IntArray = netVersionTail.copyOf()
    }

    private val CN_FALLBACK = StaticProtocolFallback(
        serverVersion = 443,
        clientVersion = 5131,
        netVersionTail = intArrayOf(22993, 23568, 0, 0, 25536),
        packageVersion = "0.17.0.431999",
        tableDate = LocalDate.of(2026, 12, 12),
        sourceNote = "网易 0.17.0/431999 包内 SV/CV 443/5131 未变；NetVersion 尾 live JoinGame 进图成功佐证（2026-12-12）",
    )

    private val INTL_FALLBACK = StaticProtocolFallback(
        serverVersion = 442,
        clientVersion = 5127,
        netVersionTail = intArrayOf(39133, 23536, 0, 0, 25504),
        packageVersion = "0.35.6.433304",
        tableDate = LocalDate.of(2026, 12, 12),
        sourceNote = "国际服 0.35.6/433304；固定字段23536由最新包libBootloader.so 0x1ad5f10确认；其余尾项仍待运行时验证",
    )

    fun staticFallback(server: ServerType): StaticProtocolFallback =
        if (server == ServerType.China) CN_FALLBACK else INTL_FALLBACK

    /**
     * 日期判断：静态表日期在 [today] 之前时优先使用静态表；
     * 表日期为今天及以后时运行时值优先（缺失才回退）。
     */
    fun preferStaticFallback(server: ServerType, today: LocalDate = LocalDate.now()): Boolean =
        staticFallback(server).tableDate.isBefore(today)

    fun netFlags(server: ServerType, mapId: Long): Int =
        MapJoinHashes.netFlags(server, mapId)

    fun netExclusiveFlags(server: ServerType, mapId: Long): Int =
        MapJoinHashes.netExclusiveFlags(server, mapId)

    /** 目标图短哈希只取运行时来源（导入包算表/checkpoint），无源返回 0。 */
    fun levelHash(server: ServerType, mapId: Long): Int =
        MapJoinHashes.ticketLevelHash(server, mapId, 0)

    fun levelId(server: ServerType): Long = HOME_LEVEL_ID
}
