package org.pushgate.phone

import java.time.Instant

/** Owned by one enrollment on the main thread. Page order is by ID, not request time. */
internal class PendingQueue {
    private val requests = linkedMapOf<String, AuthChallenge>()
    val rows: List<AuthChallenge>
        get() = requests.values.sortedBy { HistoryRecords.parseMillis(it.requestedAt) ?: Long.MAX_VALUE }

    fun ids() = requests.keys.toSet()
    operator fun get(id: String) = requests[id]
    fun remove(id: String) = requests.remove(id)

    fun offer(row: AuthChallenge, now: Instant = Instant.now()) {
        if (row.isActionable(now)) requests[row.id] = row
    }

    // A live arrival while the snapshot was in flight is outside its scope.
    fun missing(atConnect: Set<String>, replayed: Set<String>) =
        requests.keys.intersect(atConnect) - replayed

    fun expired(now: Instant = Instant.now()) =
        requests.values.filterNot { it.isActionable(now) }.map { it.id }

    fun nextExpiryMillis(now: Instant = Instant.now()) =
        requests.values.minOfOrNull { it.remainingLifetimeMillis(now) ?: 0L }
}

/** Approve only unchanged requests shown at the tap so the batch matches what the user saw. */
internal class ApprovalBatch(rows: List<AuthChallenge>) {
    private val remaining = ArrayDeque(rows)

    fun next(queue: PendingQueue, now: Instant = Instant.now()): AuthChallenge? {
        while (remaining.isNotEmpty()) {
            val row = remaining.removeFirst()
            if (queue[row.id] == row && row.isActionable(now)) return row
        }
        return null
    }
}
