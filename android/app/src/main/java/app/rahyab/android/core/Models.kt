// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.core

import org.json.JSONArray
import org.json.JSONObject

data class CoreEvent(
    val type: String,
    val strategy: String = "",
    val endpoint: String = "",
    val message: String = "",
    val state: String = "",
) {
    /** Latency of a test_ok event ("123ms confirmed=true"). */
    val latencyMs: Int? get() = Regex("""(\d+)ms""").find(message)?.groupValues?.get(1)?.toIntOrNull()
    val confirmed: Boolean get() = message.contains("confirmed=true")

    companion object {
        fun parse(json: String): CoreEvent? = runCatching {
            val o = JSONObject(json)
            CoreEvent(
                type = o.optString("type"),
                strategy = o.optString("strategy"),
                endpoint = o.optString("endpoint"),
                message = o.optString("message"),
            )
        }.getOrNull()
    }
}

data class StrategyInfo(
    val id: String,
    val name: String,
    val transport: String,
    val tags: List<String>,
    val custom: Boolean,
    val steps: String,
)

data class StrategyList(val runnable: List<StrategyInfo>, val skipped: Map<String, String>) {
    companion object {
        fun parse(json: String): StrategyList {
            val o = JSONObject(json)
            val arr = o.optJSONArray("runnable") ?: JSONArray()
            val list = (0 until arr.length()).map { i ->
                val s = arr.getJSONObject(i)
                StrategyInfo(
                    id = s.optString("id"),
                    name = s.optString("name"),
                    transport = s.optString("transport"),
                    tags = s.optJSONArray("tags").strings(),
                    custom = s.optBoolean("custom"),
                    steps = s.optString("steps"),
                )
            }
            val sk = o.optJSONObject("skipped")
            val skipped = sk?.keys()?.asSequence()?.associateWith { sk.optString(it) } ?: emptyMap()
            return StrategyList(list, skipped)
        }
    }
}

data class StrategyRecord(
    val ok: Int,
    val fail: Int,
    val avgMs: Double,
    val confirmed: Boolean,
    val lastError: String,
    val endpoint: String,
)

data class Results(val network: String, val order: List<String>, val records: Map<String, StrategyRecord>) {
    companion object {
        fun parse(json: String): Results {
            val o = JSONObject(json)
            val r = o.optJSONObject("results") ?: JSONObject()
            val recs = r.keys().asSequence().associateWith { id ->
                val x = r.getJSONObject(id)
                StrategyRecord(
                    ok = x.optInt("ok"), fail = x.optInt("fail"), avgMs = x.optDouble("avg_ms", 0.0),
                    confirmed = x.optBoolean("confirmed"), lastError = x.optString("last_error"),
                    endpoint = x.optString("endpoint"),
                )
            }
            return Results(o.optString("network"), o.optJSONArray("order").strings(), recs)
        }
    }
}

data class CoreStatus(
    val state: String,
    val strategy: String,
    val transport: String,
    val endpoint: String,
    val since: Long,
    val rx: Long,
    val tx: Long,
) {
    companion object {
        fun parse(json: String): CoreStatus {
            val o = JSONObject(json)
            return CoreStatus(
                o.optString("state", "stopped"), o.optString("strategy"), o.optString("transport"),
                o.optString("endpoint"), o.optLong("since"), o.optLong("rx"), o.optLong("tx"),
            )
        }
    }
}

data class TestResult(val strategy: String, val ok: Boolean, val confirmed: Boolean, val latencyMs: Long, val error: String)

fun parseScan(json: String): List<TestResult> {
    val arr = runCatching { JSONArray(json) }.getOrNull() ?: return emptyList()
    return (0 until arr.length()).map { i ->
        val o = arr.getJSONObject(i)
        TestResult(
            o.optString("strategy"), o.optBoolean("ok"), o.optBoolean("confirmed"),
            o.optLong("latency_ns") / 1_000_000, o.optString("error"),
        )
    }
}

data class Check(val name: String, val target: String, val ok: Boolean, val ms: Long, val detail: String, val verdict: String)

data class DiagReport(
    val json: String,
    val network: String,
    val catalog: Long,
    val checks: List<Check>,
    val best: List<String>,
    val summary: List<String>,
) {
    companion object {
        fun parse(json: String): DiagReport {
            val o = JSONObject(json)
            val arr = o.optJSONArray("checks") ?: JSONArray()
            val checks = (0 until arr.length()).map { i ->
                val c = arr.getJSONObject(i)
                Check(
                    c.optString("name"), c.optString("target"), c.optBoolean("ok"), c.optLong("ms"),
                    c.optString("detail"), c.optString("verdict"),
                )
            }.sortedWith(compareBy({ it.name }, { it.target }))
            return DiagReport(
                json = o.toString(2),
                network = o.optString("network"),
                catalog = o.optLong("catalog_version"),
                checks = checks,
                best = o.optJSONArray("best_strategies").strings(),
                summary = o.optJSONArray("summary").strings(),
            )
        }
    }
}

data class AccountInfo(val masqueId: String?, val wgId: String?) {
    val registered: Boolean get() = masqueId != null || wgId != null

    companion object {
        fun parse(json: String): AccountInfo {
            val o = JSONObject(json)
            return AccountInfo(
                o.optJSONObject("masque")?.optString("device_id")?.takeIf { it.isNotEmpty() },
                o.optJSONObject("wireguard")?.optString("device_id")?.takeIf { it.isNotEmpty() },
            )
        }
    }
}

fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).map { optString(it) }
