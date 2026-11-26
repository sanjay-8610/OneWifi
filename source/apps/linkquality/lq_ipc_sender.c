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

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lq_ipc_sender.h"
#include "wifi_mgr.h"
#include "wifi_util.h"
#include "run_qmgr.h"

static const char *lq_msg_type_str(uint32_t type)
{
    switch (type) {
    case LQ_IPC_MSG_PERIODIC_STATS:   return "PERIODIC_STATS";
    case LQ_IPC_MSG_DISCONNECT:       return "DISCONNECT";
    case LQ_IPC_MSG_RAPID_DISCONNECT: return "RAPID_DISCONNECT";
    case LQ_IPC_MSG_CAFFINITY_EVENT:  return "CAFFINITY_EVENT";
    case LQ_IPC_MSG_REGISTER_STA:     return "REGISTER_STA";
    case LQ_IPC_MSG_UNREGISTER_STA:   return "UNREGISTER_STA";
    case LQ_IPC_MSG_REINIT_METRICS:   return "REINIT_METRICS";
    case LQ_IPC_MSG_VAP_DOWN:         return "VAP_DOWN";
    default:                          return "UNKNOWN";
    }
}

static void lq_ipc_log_stats_entries(uint32_t msg_type, const void *entries,
                                     uint32_t count, size_t entry_size)
{
    /* Log per-entry detail for stats_arg_t-bearing messages */
    if (entry_size != sizeof(stats_arg_t) || count == 0 || !entries) {
        return;
    }

    const stats_arg_t *s = (const stats_arg_t *)entries;
    for (uint32_t i = 0; i < count; i++) {
        wifi_util_dbg_print(WIFI_APPS,
            "%s [IPC-SEND] %s [%u/%u] MAC=%s status_code=%u event=%d "
            "conn_time=%llds disconn_time=%llds snr=%d vap=%u radio=%u\n",
            __func__, lq_msg_type_str(msg_type), i + 1, count,
            s[i].mac_str, s[i].status_code, s[i].event,
            (long long)s[i].total_connected_time.tv_sec,
            (long long)s[i].total_disconnected_time.tv_sec,
            s[i].dev.cli_SNR, s[i].vap_index, s[i].radio_index);

        /* CONN-STATUS trace: log every event that can change connected state */
        if (msg_type == LQ_IPC_MSG_CAFFINITY_EVENT || msg_type == LQ_IPC_MSG_DISCONNECT
                || msg_type == LQ_IPC_MSG_RAPID_DISCONNECT || msg_type == LQ_IPC_MSG_PERIODIC_STATS) {
            wifi_util_dbg_print(WIFI_APPS,
                "CONN-STATUS [SEND] MAC=%s msg=%s event=%d status_code=%u "
                "conn_time=%llds disconn_time=%llds\n",
                s[i].mac_str, lq_msg_type_str(msg_type), s[i].event, s[i].status_code,
                (long long)s[i].total_connected_time.tv_sec,
                (long long)s[i].total_disconnected_time.tv_sec);
        }
	/* AUTH-ASSOC-CODE trace: reason/status codes forwarded onewifi -> WEI */
	if (msg_type == LQ_IPC_MSG_CAFFINITY_EVENT) {
            wifi_util_info_print(WIFI_APPS,
                "AUTH-ASSOC-CODE [IPC-SEND] MAC=%s event=%d status_code=%u vap=%u radio=%u\n",
                s[i].mac_str, s[i].event, s[i].status_code, s[i].vap_index, s[i].radio_index);
        }
    }
}

/* ---- Shared-memory ring (segment is created and owned by wei) ---- */
static pthread_mutex_t    lq_shm_lock = PTHREAD_MUTEX_INITIALIZER;
static lq_shm_ring_t     *lq_shm = NULL;
static size_t             lq_shm_map_sz;
static uint32_t           lq_shm_cap;       /* validated copy of lq_shm->capacity */
static unsigned long      lq_shm_drops;
static int                lq_shm_absent_logged;

/* Map wei's ring if it exists and is valid. Called with lq_shm_lock held. */
static int lq_shm_attach(void)
{
    struct stat st;
    int fd = shm_open(LQ_STATS_SHM_NAME, O_RDWR, 0);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &st) < 0 || (size_t)st.st_size <= sizeof(lq_shm_ring_t)) {
        close(fd);
        return -1;
    }
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        return -1;
    }

    lq_shm_ring_t *r = (lq_shm_ring_t *)p;
    uint32_t cap = 0;
    if (__atomic_load_n(&r->magic, __ATOMIC_ACQUIRE) == LQ_SHM_MAGIC &&
        r->version == LQ_SHM_VERSION && r->entry_sz == sizeof(stats_arg_t)) {
        cap = r->capacity;
    }
    if (cap == 0 || (cap & (cap - 1)) != 0 ||
        sizeof(lq_shm_ring_t) + cap > (size_t)st.st_size) {
        munmap(p, (size_t)st.st_size);
        return -1;
    }

    lq_shm        = r;
    lq_shm_map_sz = (size_t)st.st_size;
    lq_shm_cap    = cap;
    lq_shm_absent_logged = 0;
    wifi_util_info_print(WIFI_APPS,
        "%s:%d [IPC-SEND] attached to shm ring %s (%u bytes)\n",
        __func__, __LINE__, LQ_STATS_SHM_NAME, cap);
    return 0;
}

/* Copy len bytes into the ring at free-running position pos, wrapping at the end. */
static void lq_shm_copy_in(uint32_t pos, const void *src, size_t len)
{
    uint32_t off   = pos & (lq_shm_cap - 1);
    size_t   first = lq_shm_cap - off;

    if (first > len) {
        first = len;
    }
    memcpy(lq_shm->data + off, src, first);
    memcpy(lq_shm->data, (const uint8_t *)src + first, len - first);
}

/*
 * Queue one TLV record in wei's shm ring. No wake-up is sent: wei checks the
 * ring on every pass of its poll() loop.
 * Returns 0 if queued, -1 if dropped (no valid ring because wei is not
 * running, ring full because wei is not draining, or payload too large).
 */
static int lq_shm_send(uint32_t msg_type, const void *entries, size_t data_sz)
{
    int rc = -1;

    if (data_sz > UINT16_MAX) {
        wifi_util_error_print(WIFI_APPS,
            "%s:%d [IPC-SEND] payload %zu exceeds uint16_t max, dropping %s\n",
            __func__, __LINE__, data_sz, lq_msg_type_str(msg_type));
        return -1;
    }

    pthread_mutex_lock(&lq_shm_lock);

    /* wei clears magic when it stops or restarts: drop the stale mapping */
    if (lq_shm != NULL && __atomic_load_n(&lq_shm->magic, __ATOMIC_ACQUIRE) != LQ_SHM_MAGIC) {
        munmap(lq_shm, lq_shm_map_sz);
        lq_shm = NULL;
        wifi_util_info_print(WIFI_APPS,
            "%s:%d [IPC-SEND] shm ring retired by wei, detached\n", __func__, __LINE__);
    }

    if (lq_shm == NULL && lq_shm_attach() != 0) {
        lq_shm_drops++;
        if (!lq_shm_absent_logged) {
            lq_shm_absent_logged = 1;
            wifi_util_info_print(WIFI_APPS,
                "%s:%d [IPC-SEND] shm ring %s not available (wei not running?), "
                "dropping messages until it is\n", __func__, __LINE__, LQ_STATS_SHM_NAME);
        }
        wifi_util_dbg_print(WIFI_APPS,
            "%s:%d [IPC-SEND] no shm ring, dropping %s (drops=%lu)\n",
            __func__, __LINE__, lq_msg_type_str(msg_type), lq_shm_drops);
    } else {
        lq_tlv_t hdr;
        size_t   rec_sz = sizeof(hdr) + data_sz;
        uint32_t head   = lq_shm->head;   /* written only here, under lq_shm_lock */
        uint32_t used   = head - __atomic_load_n(&lq_shm->tail, __ATOMIC_ACQUIRE);

        if (used > lq_shm_cap || rec_sz > lq_shm_cap - used) {
            lq_shm_drops++;
            wifi_util_dbg_print(WIFI_APPS,
                "%s:%d [IPC-SEND] shm ring full, dropping %s (%zu bytes, drops=%lu)\n",
                __func__, __LINE__, lq_msg_type_str(msg_type), rec_sz, lq_shm_drops);
        } else {
            hdr.type = (uint8_t)msg_type;
            hdr.len  = (uint16_t)data_sz;
            lq_shm_copy_in(head, &hdr, sizeof(hdr));
            if (data_sz > 0) {
                lq_shm_copy_in(head + (uint32_t)sizeof(hdr), entries, data_sz);
            }
            /* Publish the record: wei reads head with acquire before copying it out */
            __atomic_store_n(&lq_shm->head, head + (uint32_t)rec_sz, __ATOMIC_RELEASE);
            wifi_util_dbg_print(WIFI_APPS,
                "%s:%d [IPC-SEND] shm ring: tlv_type=%s(%u) record_sz=%zu\n",
                __func__, __LINE__, lq_msg_type_str(msg_type), msg_type, rec_sz);
            rc = 0;
        }
    }

    pthread_mutex_unlock(&lq_shm_lock);
    return rc;
}

int lq_ipc_send(uint32_t msg_type, const void *entries,
                uint32_t count, size_t entry_size)
{
    /* Log per-entry details for stats_arg_t messages */
    if (msg_type !=  LQ_IPC_MSG_REGISTER_STA && msg_type !=  LQ_IPC_MSG_UNREGISTER_STA 
     &&  msg_type !=  LQ_IPC_MSG_REINIT_METRICS )
    lq_ipc_log_stats_entries(msg_type, entries, count, entry_size);

    if (count != 0 && entries == NULL) {
        return -1;
    }

    /* Filter: only forward events for private VAPs (private_ssid*) */
    if (msg_type !=  LQ_IPC_MSG_REGISTER_STA && msg_type !=  LQ_IPC_MSG_UNREGISTER_STA 
     && msg_type !=  LQ_IPC_MSG_REINIT_METRICS ) {
        if (entry_size == sizeof(stats_arg_t) && count > 0 ) {
            wifi_mgr_t *mgr = get_wifimgr_obj();
            if (mgr != NULL) {
                const stats_arg_t *s = (const stats_arg_t *)entries;
                for (uint32_t i = 0; i < count; i++) {
                    if ((is_vap_private(&mgr->hal_cap.wifi_prop, s[i].vap_index) != TRUE) &&
                      (is_vap_mesh_sta(&mgr->hal_cap.wifi_prop, s[i].vap_index) != TRUE)   ) {
                        wifi_util_dbg_print(WIFI_APPS,
                            "%s:%d [IPC-SEND] dropping %s: vap_index=%u is not a private/station VAP\n",
                            __func__, __LINE__, lq_msg_type_str(msg_type), s[i].vap_index);
                        return 0;
                    }
                }
            }
        }
    }

    /* Shared-memory ring is the only transport to wei */
    return lq_shm_send(msg_type, entries, (size_t)count * entry_size);
}
