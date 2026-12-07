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
    fun matchesSharedSwiftAndPythonWireFixture() {
        val document = JSONObject()
            .put("shard_index", 2)
            .put("type", "edge.shard.fetch")
        val expected = "0000002b7b2273686172645f696e646578223a322c2274797065223a22656467652e73686172642e6665746368227d"
        val actual = EdgeProtocolFrame.encode(document)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        assertEquals(expected, actual)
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
