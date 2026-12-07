package org.iaogpt.edge

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class EdgeProtocolFrameTest {
    @Test
    fun roundTripsProtocolFrame() {
        val document = JSONObject().put("type", "edge.shard.fetch").put("shard_index", 3)
        val decoded = EdgeProtocolFrame.decode(EdgeProtocolFrame.encode(document))
        assertEquals("edge.shard.fetch", decoded.getString("type"))
        assertEquals(3, decoded.getInt("shard_index"))
    }

    @Test
    fun rejectsTruncatedAndOversizedFrames() {
        assertThrows(IllegalArgumentException::class.java) {
            EdgeProtocolFrame.decode(byteArrayOf(0, 0, 0))
        }
        val invalid = byteArrayOf(0x7f, 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0)
        assertThrows(IllegalArgumentException::class.java) {
            EdgeProtocolFrame.decode(invalid)
        }
    }
}
