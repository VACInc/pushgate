package org.pushgate.phone

import org.junit.Assert.*
import org.junit.Test
import java.time.Instant

class PendingQueueTest {
    private val now = Instant.parse("2030-01-01T00:00:00Z")
    private fun row(id: String, start: Long, end: Long) = AuthChallenge(
        id, "user", "host", "SSH", null, null, now.plusSeconds(start).toString(),
        now.plusSeconds(end).toString(), false
    )

    @Test fun replayAndLiveArrivalsMergeByTimeAndKeepTiesStable() {
        val queue = PendingQueue()
        val a = row("a", -3, 60)
        val b = row("b", -1, 1)
        val c = row("c", -1, 30)
        listOf(b, c, a, b, row("old", -5, 0)).forEach { queue.offer(it, now) }
        assertEquals(listOf(a, b, c), queue.rows)
        assertEquals(1000L, queue.nextExpiryMillis(now))
        assertEquals(listOf("b"), queue.expired(now.plusSeconds(1)))
        queue.remove("b")
        assertEquals(29000L, queue.nextExpiryMillis(now.plusSeconds(1)))
        assertEquals(listOf(a, c), queue.rows)
    }

    @Test fun snapshotDoesNotFollowChangesToMembershipOrRequirements() {
        val queue = PendingQueue()
        val a = row("a", -3, 40)
        val b = row("b", -2, 20)
        val c = row("c", -1, 30)
        listOf(a, b, c).forEach { queue.offer(it, now) }
        val batch = ApprovalBatch(queue.rows)
        assertEquals(a, batch.next(queue, now))
        queue.remove("b")
        queue.offer(c.copy(requireBiometric = true), now)
        queue.offer(row("late", 0, 60), now)
        assertNull(batch.next(queue, now))
        assertTrue(queue.rows.first { it.id == "c" }.requireBiometric)
    }

    @Test fun staleOrMissingRowsAreSkippedWithoutSpendingNewArrivals() {
        val queue = PendingQueue()
        val a = row("a", -3, 1)
        val b = row("b", -2, 50)
        val c = row("c", -1, 30)
        listOf(a, b, c).forEach { queue.offer(it, now) }
        val atConnect = queue.ids()
        queue.offer(row("live", 0, 60), now)
        assertEquals(setOf("b"), queue.missing(atConnect, setOf("a", "c")))
        val batch = ApprovalBatch(queue.rows)
        queue.remove("b")
        assertEquals(c, batch.next(queue, now.plusSeconds(1)))
    }
}
