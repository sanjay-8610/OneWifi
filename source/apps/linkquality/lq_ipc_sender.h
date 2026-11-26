/************************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:
  Copyright 2018 RDK Management
  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at
  http://www.apache.org/licenses/LICENSE-2.0
  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 **************************************************************************/

#ifndef LQ_IPC_SENDER_H
#define LQ_IPC_SENDER_H

#include <stdint.h>
#include <stddef.h>

/*
 * POSIX shared-memory ring (shm_open + mmap) — the only IPC channel between
 * OneWifi (sender) and wei (receiver). wei creates and owns the segment;
 * OneWifi attaches to it and writes records. While no valid ring exists
 * (wei not running yet) messages are dropped.
 */
#define LQ_STATS_SHM_NAME    "/linkquality_stats_shm"
#define LQ_SHM_MAGIC         0x4C515348u   /* "LQSH"; 0 = retired by wei */
#define LQ_SHM_VERSION       1

/*
 * IPC message types — each maps to a qmgr function in linkquality-stats.
 *
 * PERIODIC_STATS   → add_stats_metrics() + periodic_caffinity_stats_update()
 * DISCONNECT       → remove_link_stats()
 * RAPID_DISCONNECT → disconnect_link_stats()
 * CAFFINITY_EVENT  → periodic_caffinity_stats_update() [single entry, HAL/DHCP]
 * REGISTER_STA     → register_station_mac() [ignite]
 * UNREGISTER_STA   → unregister_station_mac() [ignite]
 * REINIT_METRICS   → reinit_link_metrics() [server_arg_t payload]
 * VAP_DOWN         → vap_down_purge() [VAP settings changed, per-VAP purge]
 */
#define LQ_IPC_MSG_PERIODIC_STATS    1
#define LQ_IPC_MSG_DISCONNECT        2
#define LQ_IPC_MSG_RAPID_DISCONNECT  3
#define LQ_IPC_MSG_CAFFINITY_EVENT   4
#define LQ_IPC_MSG_REGISTER_STA      5
#define LQ_IPC_MSG_UNREGISTER_STA    6
#define LQ_IPC_MSG_REINIT_METRICS    7
#define LQ_IPC_MSG_VAP_DOWN          8

/*
 * LQ TLV — each shm ring record is a single TLV, no wrapper header.
 *
 *   type  – LQ_IPC_MSG_* (1–10); uint8_t is sufficient
 *   len   – payload byte count; uint16_t covers all realistic payloads
 *   value – raw payload bytes (stats_arg_t[], server_arg_t, MAC string, etc.)
 *
 * Total header: 3 bytes (packed). The record size is sizeof(lq_tlv_t) + len.
 * The receiver derives element count from len / sizeof(element_type).
 */
typedef struct {
    uint8_t  type;
    uint16_t len;
    uint8_t  value[];
} __attribute__((__packed__)) lq_tlv_t;

/*
 * Shared-memory ring layout (must match wei_receiver.h). data[] holds
 * back-to-back lq_tlv_t records (header + value) and wraps at capacity.
 * head/tail are free-running byte counters: head is written only by OneWifi,
 * tail only by wei.
 */
typedef struct {
    uint32_t magic;     /* LQ_SHM_MAGIC once initialised */
    uint32_t version;   /* LQ_SHM_VERSION */
    uint32_t entry_sz;  /* sizeof(stats_arg_t) as built into wei */
    uint32_t capacity;  /* bytes in data[], power of 2 */
    uint32_t head;
    uint32_t tail;
    uint8_t  data[];
} lq_shm_ring_t;

/*
 * Send a link-quality event to wei through its shared-memory ring.
 *
 *   msg_type   – LQ_IPC_MSG_*
 *   entries    – pointer to count × entry_size bytes (stats_arg_t array, etc.)
 *   count      – number of entries (0 for payload-less messages)
 *   entry_size – sizeof one entry
 *
 * Returns 0 on success, -1 on error or drop (ring missing or full; non-fatal —
 * logged and ignored by caller).
 */
int lq_ipc_send(uint32_t msg_type, const void *entries,
                uint32_t count, size_t entry_size);

#endif /* LQ_IPC_SENDER_H */
