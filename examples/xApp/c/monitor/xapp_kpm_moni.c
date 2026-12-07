/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "../../../../src/util/alg_ds/alg/defer.h"
#include "../../../../src/util/alg_ds/alg/murmur_hash_32.h"
#include "../../../../src/util/alg_ds/ds/assoc_container/assoc_generic.h"
#include "../../../../src/util/alg_ds/ds/lock_guard/lock_guard.h"
#include "../../../../src/util/e.h"
#include "../../../../src/util/time_now_us.h"
#include "../../../../src/xApp/e42_xapp_api.h"
#include "../metrics_factory.h"
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define COLOR_RED "\x1b[31m"
#define COLOR_GREEN "\x1b[32m"
#define COLOR_YELLOW "\x1b[33m"
#define COLOR_BLUE "\x1b[34m"
#define COLOR_MAGENTA "\x1b[35m"
#define COLOR_CYAN "\x1b[36m"
#define COLOR_RESET "\x1b[0m"

static uint64_t const period_ms = 1000;

static pthread_mutex_t mtx;

static char current_e2_node_id[256];
static uint8_t cfg_slicing_sst = 1;
static uint32_t cfg_slicing_sd = 0xFFFFFF;

static
assoc_ht_open_t ht = {0};

static
uint32_t hash_func(const void* key_v)
{
  char* key = *(char**)(key_v);
  static const uint32_t seed = 42;
  return murmur3_32((uint8_t*)key, strlen(key), seed);
}

static
bool cmp_str(const void* a, const void* b)
{
  char* a_str = *(char**)(a);
  char* b_str = *(char**)(b);

  int const ret = strcmp(a_str, b_str);
  return ret == 0;
}

static
void free_str(void* key, void* value)
{
  free(*(char**)key);
  free(value);
}

static
void free_kpm_meas_unit_hash_table(void)
{
  assoc_ht_open_free(&ht);
}

static
void init_kpm_meas_unit_hash_table(void)
{
  FILE *fp = fopen(KPM_MEAS_LIST, "r");
  if (!fp) {
    printf("Cannot open the file \"%s\".\n", KPM_MEAS_LIST);
    perror("Error");
    return;
  }

  assoc_ht_open_init(&ht, sizeof(char*), cmp_str, free_str, hash_func);
  char line[128];
  while (fgets(line, sizeof(line), fp)) {
    char *col1, *col2;
    sscanf(line, "%ms %ms", &col1, &col2);
    assoc_ht_open_insert(&ht, &col1, sizeof(char*), col2);
  }
  fclose(fp);
}

static char *get_meas_unit(const char *name) {
  char *val = assoc_ht_open_value(&ht, &name);
  if (!val || strcmp(val, "[]") == 0) {
    return "";
  }
  return val;
}

static __attribute__((unused)) int get_mapped_node_id(const char *node_type, uint32_t orig_id) {
  static struct {
    char type[32];
    uint32_t orig_id;
    int mapped_id;
  } id_map[256];
  static int id_map_count = 0;

  for (int i = 0; i < id_map_count; i++) {
    if (strcmp(id_map[i].type, node_type) == 0 && id_map[i].orig_id == orig_id) {
      return id_map[i].mapped_id;
    }
  }

  int new_id = 1;
  for (int i = 0; i < id_map_count; i++) {
    if (strcmp(id_map[i].type, node_type) == 0) {
      new_id++;
    }
  }

  if (id_map_count < 256) {
    strncpy(id_map[id_map_count].type, node_type, sizeof(id_map[0].type) - 1);
    id_map[id_map_count].orig_id = orig_id;
    id_map[id_map_count].mapped_id = new_id;
    id_map_count++;
  }

  return new_id;
}

static void log_gnb_ue_id(ue_id_e2sm_t ue_id) {
  if (ue_id.gnb.gnb_cu_ue_f1ap_lst != NULL) {
    for (size_t i = 0; i < ue_id.gnb.gnb_cu_ue_f1ap_lst_len; i++) {
      printf("UE ID type = gNB-CU, gnb_cu_ue_f1ap = %u\n", ue_id.gnb.gnb_cu_ue_f1ap_lst[i]);
    }
  } else {
    printf("UE ID type = gNB, amf_ue_ngap_id = %lu\n", ue_id.gnb.amf_ue_ngap_id);
  }
  if (ue_id.gnb.ran_ue_id != NULL) {
    printf("ran_ue_id = %lx\n", *ue_id.gnb.ran_ue_id); // RAN UE NGAP ID
  }
}

static
void log_du_ue_id(ue_id_e2sm_t ue_id)
{
  printf("UE ID type = gNB-DU, gnb_cu_ue_f1ap = %u\n", ue_id.gnb_du.gnb_cu_ue_f1ap);
  if (ue_id.gnb_du.ran_ue_id != NULL) {
    printf("ran_ue_id = %lx\n", *ue_id.gnb_du.ran_ue_id); // RAN UE NGAP ID
  }
}

static
void log_cuup_ue_id(ue_id_e2sm_t ue_id)
{
  printf("UE ID type = gNB-CU-UP, gnb_cu_cp_ue_e1ap = %u\n", ue_id.gnb_cu_up.gnb_cu_cp_ue_e1ap);
  if (ue_id.gnb_cu_up.ran_ue_id != NULL) {
    printf("ran_ue_id = %lx\n", *ue_id.gnb_cu_up.ran_ue_id); // RAN UE NGAP ID
  }
}

typedef void (*log_ue_id)(ue_id_e2sm_t ue_id);

static
log_ue_id log_ue_id_e2sm[END_UE_ID_E2SM] = {
    log_gnb_ue_id, // common for gNB-mono, CU and CU-CP
    log_du_ue_id,
    log_cuup_ue_id,
    NULL,
    NULL,
    NULL,
    NULL,
};

static
void log_int_value(const char *name_str, const label_info_lst_t label_info, const meas_record_lst_t meas_record)
{
  char *name_unit = get_meas_unit(name_str);
  if (label_info.noLabel != NULL) {
    printf(COLOR_CYAN "%s" COLOR_RESET " = %d " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_str, meas_record.int_val,
           name_unit);
  } else if (label_info.distBinX != NULL && meas_record.int_val > 0) {
    printf(COLOR_CYAN "%s[BinX=%d", name_str, *label_info.distBinX);
    if (label_info.distBinY != NULL) {
      printf("][BinY=%d", *label_info.distBinY);
    }
    if (label_info.distBinZ != NULL) {
      printf("][BinZ=%d", *label_info.distBinZ);
    }
    printf("]" COLOR_RESET " = %d " COLOR_MAGENTA "%s" COLOR_RESET "\n", meas_record.int_val, name_unit);
  }
}

static void log_real_value(const char *name_str, const label_info_lst_t label_info,
                           const meas_record_lst_t meas_record) {
  char *name_unit = get_meas_unit(name_str);
  if (label_info.noLabel != NULL) {
    if (isnan(meas_record.real_val)) {
      printf(COLOR_CYAN "%s" COLOR_RESET " =  " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_str, name_unit);
    } else {
      printf(COLOR_CYAN "%s" COLOR_RESET " = %.2f " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_str, meas_record.real_val,
             name_unit);
    }
  } else if (label_info.distBinX != NULL) {
    printf(COLOR_CYAN "%s[BinX=%d", name_str, *label_info.distBinX);
    if (label_info.distBinY != NULL) {
      printf("][BinY=%d", *label_info.distBinY);
    }
    if (label_info.distBinZ != NULL) {
      printf("][BinZ=%d", *label_info.distBinZ);
    }
    if (isnan(meas_record.real_val)) {
      printf("]" COLOR_RESET " =  " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_unit);
    } else {
      printf("]" COLOR_RESET " = %.2f " COLOR_MAGENTA "%s" COLOR_RESET "\n", meas_record.real_val, name_unit);
    }
  }
}

static void log_no_value(const char *name_str, const label_info_lst_t label_info, const meas_record_lst_t meas_record) {
  (void)meas_record;
  char *name_unit = get_meas_unit(name_str);
  if (label_info.noLabel != NULL) {
    printf(COLOR_CYAN "%s" COLOR_RESET " = NULL " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_str, name_unit);
  } else if (label_info.distBinX != NULL) {
    printf(COLOR_CYAN "%s[BinX=%d", name_str, *label_info.distBinX);
    if (label_info.distBinY != NULL) {
      printf("][BinY=%d", *label_info.distBinY);
    }
    if (label_info.distBinZ != NULL) {
      printf("][BinZ=%d", *label_info.distBinZ);
    }
    printf("]" COLOR_RESET " = NULL " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_unit);
  }
}

typedef void (*log_meas_value)(const char *name_str, const label_info_lst_t label_info, const meas_record_lst_t meas_record);

static
log_meas_value get_meas_value[END_MEAS_VALUE] = {
    log_int_value,
    log_real_value,
    log_no_value,
};

static
void match_meas_name_type(const meas_type_t meas_type, const label_info_lst_t label_info, const meas_record_lst_t record_item)
{
  // Get the value of the Measurement
  if (record_item.value >= END_MEAS_VALUE || get_meas_value[record_item.value] == NULL) {
    printf("[xApp] WARNING: Unsupported measurement value type %d\n", record_item.value);
    return;
  }
  char *name_str = cp_ba_to_str(meas_type.name);
  get_meas_value[record_item.value](name_str, label_info, record_item);
  free(name_str);
}

static
void match_id_meas_type(const meas_type_t meas_type, const label_info_lst_t label_info, const meas_record_lst_t record_item)
{
  (void)meas_type;
  (void)label_info;
  (void)record_item;
  assert(false && "ID Measurement Type not yet supported");
}

typedef void (*check_meas_type)(const meas_type_t meas_type, const label_info_lst_t label_info, const meas_record_lst_t meas_record);

static
check_meas_type match_meas_type[END_MEAS_TYPE] = {
    match_meas_name_type,
    match_id_meas_type,
};

static
void log_kpm_measurements(kpm_ind_msg_format_1_t const* msg_frm_1)
{
  assert(msg_frm_1->meas_info_lst_len > 0 && "Cannot correctly print measurements");

  // UE Measurements per granularity period
  for (size_t j = 0; j < msg_frm_1->meas_data_lst_len; j++) {
    meas_data_lst_t const data_item = msg_frm_1->meas_data_lst[j];

    size_t rec_idx = 0;
    for (size_t i = 0; i < msg_frm_1->meas_info_lst_len; i++) {
      const meas_info_format_1_lst_t info_item = msg_frm_1->meas_info_lst[i];
      if (info_item.label_info_lst_len > 1 && info_item.meas_type.type == NAME_MEAS_TYPE) {
        char *name_str = cp_ba_to_str(info_item.meas_type.name);
        char *name_unit = get_meas_unit(name_str);
        char arr_str[8192];
        format_meas_record_array(arr_str, sizeof(arr_str), info_item.label_info_lst, info_item.label_info_lst_len,
                                 data_item.meas_record_lst, rec_idx);
        printf(COLOR_CYAN "%s" COLOR_RESET " = %s " COLOR_MAGENTA "%s" COLOR_RESET "\n", name_str, arr_str, name_unit);

        factory_metrics_array_t f_metrics =
            process_metric_factory(current_e2_node_id, name_str, info_item.label_info_lst, info_item.label_info_lst_len,
                                   data_item.meas_record_lst, rec_idx);
        for (size_t m = 0; m < f_metrics.count; m++) {
          char *f_name_unit = get_meas_unit(f_metrics.metrics[m].name);
          if (!f_name_unit || f_name_unit[0] == '\0') {
            if (strncmp(f_metrics.metrics[m].name, "RSRP", 4) == 0) {
              f_name_unit = "[dBm]";
            } else if (strncmp(f_metrics.metrics[m].name, "SINR", 4) == 0) {
              f_name_unit = "[dB]";
            } else {
              f_name_unit = "";
            }
          }

          if (f_metrics.metrics[m].value_type == 0) {
            printf(COLOR_CYAN "%s" COLOR_RESET " = %d " COLOR_MAGENTA "%s" COLOR_RESET "\n", f_metrics.metrics[m].name,
                   f_metrics.metrics[m].int_val, f_name_unit);
          } else {
            if (isnan(f_metrics.metrics[m].real_val)) {
              printf(COLOR_CYAN "%s" COLOR_RESET " =  " COLOR_MAGENTA "%s" COLOR_RESET "\n", f_metrics.metrics[m].name,
                     f_name_unit);
            } else {
              printf(COLOR_CYAN "%s" COLOR_RESET " = %.2f " COLOR_MAGENTA "%s" COLOR_RESET "\n",
                     f_metrics.metrics[m].name, f_metrics.metrics[m].real_val, f_name_unit);
            }
          }
        }
        free_factory_metrics(&f_metrics);
        free(name_str);
        rec_idx += info_item.label_info_lst_len;
      } else {
        for (size_t z = 0; z < info_item.label_info_lst_len; z++) {
          const label_info_lst_t label_info = info_item.label_info_lst[z];
          const meas_record_lst_t record_item = data_item.meas_record_lst[rec_idx++];

          match_meas_type[info_item.meas_type.type](info_item.meas_type, label_info, record_item);

          if (data_item.incomplete_flag && *data_item.incomplete_flag == TRUE_ENUM_VALUE) {
            printf("Measurement Record not reliable\n");
          }
        }
      }
    }
  }
}

static
void log_kpm_ind_msg_frm_3(kpm_ind_msg_format_3_t const* msg)
{
  // Reported list of measurements per UE
  for (size_t i = 0; i < msg->ue_meas_report_lst_len; i++) {
    // log UE ID
    ue_id_e2sm_t const ue_id_e2sm = msg->meas_report_per_ue[i].ue_meas_report_lst;
    ue_id_e2sm_e const type = ue_id_e2sm.type;
    if (type < END_UE_ID_E2SM && log_ue_id_e2sm[type] != NULL) {
      log_ue_id_e2sm[type](ue_id_e2sm);
    }

    // log measurements
    log_kpm_measurements(&msg->meas_report_per_ue[i].ind_msg_format_1);
  }
}

static void log_format_2_ue(void *context, const ue_id_e2sm_t *ue_id) {
  (void)context;
  if (ue_id->type < END_UE_ID_E2SM && log_ue_id_e2sm[ue_id->type] != NULL) {
    log_ue_id_e2sm[ue_id->type](*ue_id);
  }
}

static void log_format_2_measurement(void *context, const meas_type_t *meas_type, const label_info_lst_t *label,
                                     const meas_record_lst_t *record) {
  (void)context;
  match_meas_type[meas_type->type](*meas_type, *label, *record);
}

static void finish_format_2_ue(void *context, bool incomplete) {
  (void)context;
  if (incomplete) {
    printf("Measurement Record not reliable\n");
  }
}

static void log_kpm_ind_msg_frm_2(kpm_ind_msg_format_2_t const *msg) {
  const kpm_format_2_visitor_t visitor = {
      .begin_ue = log_format_2_ue,
      .measurement = log_format_2_measurement,
      .end_ue = finish_format_2_ue,
  };
  kpm_visit_format_2(msg, &visitor, NULL);
}

static __attribute__((unused)) void load_slice_from_env(void) {
  const char *s;
  char *end = NULL;
  errno = 0;

  s = getenv("SST");
  if (s && *s) {
    unsigned long v = strtoul(s, &end, 0);
    if (end != s && errno == 0 && v <= 0xFFul) {
      cfg_slicing_sst = (uint8_t)v;
    }
  }

  errno = 0;
  end = NULL;
  s = getenv("SD");
  if (s && *s) {
    unsigned long v = strtoul(s, &end, 0);
    if (end != s && errno == 0) {
      cfg_slicing_sd = ((uint32_t)v) & 0xFFFFFFu;
    }
  }

  printf("[xApp] Using S-NSSAI SST=%u SD=%06x (env SST/SD can override)\n", (unsigned)cfg_slicing_sst,
         (unsigned)(cfg_slicing_sd & 0xFFFFFFu));
}

static void sm_cb_kpm(sm_ag_if_rd_t const *rd, global_e2_node_id_t const *node_id) {
  assert(rd != NULL);
  assert(rd->type == INDICATION_MSG_AGENT_IF_ANS_V0);
  assert(rd->ind.type == KPM_STATS_V3_0);

  // Reading Indication Message Format 3
  kpm_ind_data_t const* ind = &rd->ind.kpm.ind;
  kpm_ric_ind_hdr_format_1_t const* hdr_frm_1 = &ind->hdr.kpm_ric_ind_hdr_format_1;

  if (node_id != NULL) {
    kpm_remember_ues(node_id, &ind->msg);
  }

#if defined KPM_V2_01 || defined KPM_V2_03
  int64_t const start_us = (int64_t)hdr_frm_1->collectStartTime * 1000000; // whole seconds in v2
#else
  int64_t const start_us = hdr_frm_1->collectStartTime;
#endif
  int64_t const now = time_now_us();
  static int counter = 1;
  {
    lock_guard(&mtx);

    format_e2_node_id(current_e2_node_id, sizeof(current_e2_node_id), node_id);
    printf("E2 node: %s\n", current_e2_node_id);
    printf("\n%7d KPM ind_msg latency = %ld [μs]\n", counter, now - start_us); // xApp <-> E2 Node

    if (ind->msg.type == FORMAT_1_INDICATION_MESSAGE) {
      format_kpm_cell_node_id(current_e2_node_id, sizeof(current_e2_node_id), node_id);
      log_kpm_measurements(&ind->msg.frm_1);
    } else if (ind->msg.type == FORMAT_2_INDICATION_MESSAGE) {
      log_kpm_ind_msg_frm_2(&ind->msg.frm_2);
    } else if (ind->msg.type == FORMAT_3_INDICATION_MESSAGE) {
      log_kpm_ind_msg_frm_3(&ind->msg.frm_3);
    } else {
      printf("KPM Indication Message %d logging not yet implemented.\n", ind->msg.type);
    }
    counter++;
  }
}

int main(int argc, char *argv[]) {
  fr_args_t args = init_fr_args(argc, argv);

  // Init the xApp
  init_xapp_api(&args);
  sleep(1);

  init_kpm_meas_unit_hash_table();

  e2_node_arr_xapp_t nodes = e2_nodes_xapp_api();
  defer({ free_e2_node_arr_xapp(&nodes); });

  assert(nodes.len > 0);

  printf("Connected E2 nodes = %d\n", nodes.len);

  pthread_mutexattr_t attr = {0};
  int rc = pthread_mutex_init(&mtx, &attr);
  assert(rc == 0);

  ////////////
  // START KPM
  ////////////
  load_slice_from_env();
  const kpm_subscription_config_t subscription_config = {
      .period_ms = period_ms,
      .sst = cfg_slicing_sst,
      .sd = cfg_slicing_sd,
      .ue_wait_ms = 5000,
  };
  kpm_subscription_set_t subscriptions = kpm_subscribe_report_styles(&nodes, 2, subscription_config, sm_cb_kpm);
  ////////////
  // END KPM
  ////////////

  xapp_wait_end_api();
  kpm_unsubscribe_report_styles(&subscriptions);

  // Stop the xApp
  while (try_stop_xapp_api() == false)
    usleep(1000);

  free_kpm_meas_unit_hash_table();
  kpm_reset_ue_registry();
  rc = pthread_mutex_destroy(&mtx);
  assert(rc == 0);

  printf("Test xApp run SUCCESSFULLY\n");
}
