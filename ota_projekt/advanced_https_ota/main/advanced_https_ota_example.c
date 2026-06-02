
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_check.h"
#include "esp_ota_ops.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

#if CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
#include "esp_efuse.h"
#endif

#if CONFIG_EXAMPLE_CONNECT_WIFI
#include "esp_wifi.h"
#endif

#if CONFIG_BT_BLE_ENABLED || CONFIG_BT_NIMBLE_ENABLED
#include "ble_api.h"
#endif

static const char *TAG = "advanced_https_ota_example";
extern const uint8_t server_cert_pem_start[] asm("_binary_ca_cert_pem_start");
extern const uint8_t server_cert_pem_end[] asm("_binary_ca_cert_pem_end");

#define OTA_URL_SIZE 256
#define MANIFEST_MAX_SIZE 32768

static const char *example_get_target_chip_name(void)
{
#if CONFIG_IDF_TARGET_ESP32S3
    return "esp32s3";
#elif CONFIG_IDF_TARGET_ESP32S2
    return "esp32s2";
#elif CONFIG_IDF_TARGET_ESP32C3
    return "esp32c3";
#elif CONFIG_IDF_TARGET_ESP32C6
    return "esp32c6";
#elif CONFIG_IDF_TARGET_ESP32C2
    return "esp32c2";
#elif CONFIG_IDF_TARGET_ESP32C5
    return "esp32c5";
#elif CONFIG_IDF_TARGET_ESP32C61
    return "esp32c61";
#elif CONFIG_IDF_TARGET_ESP32P4
    return "esp32p4";
#elif CONFIG_IDF_TARGET_ESP32H2
    return "esp32h2";
#elif CONFIG_IDF_TARGET_ESP32H4
    return "esp32h4";
#else
    return "esp32";
#endif
}

static bool example_extract_json_string_value(const char *line, const char *key, char *out, size_t out_size)
{
    const char *key_pos = strstr(line, key);
    if (key_pos == NULL) {
        return false;
    }

    const char *colon = strchr(key_pos, ':');
    if (colon == NULL) {
        return false;
    }

    const char *first_quote = strchr(colon, '"');
    if (first_quote == NULL) {
        return false;
    }

    const char *second_quote = strchr(first_quote + 1, '"');
    if (second_quote == NULL) {
        return false;
    }

    size_t value_len = (size_t)(second_quote - first_quote - 1);
    if (value_len >= out_size) {
        value_len = out_size - 1;
    }

    memcpy(out, first_quote + 1, value_len);
    out[value_len] = '\0';
    return true;
}

static int example_compare_versions(const char *left, const char *right)
{
    int left_major = 0, left_minor = 0, left_patch = 0;
    int right_major = 0, right_minor = 0, right_patch = 0;

    sscanf(left, "%d.%d.%d", &left_major, &left_minor, &left_patch);
    sscanf(right, "%d.%d.%d", &right_major, &right_minor, &right_patch);

    if (left_major != right_major) {
        return (left_major > right_major) ? 1 : -1;
    }
    if (left_minor != right_minor) {
        return (left_minor > right_minor) ? 1 : -1;
    }
    if (left_patch != right_patch) {
        return (left_patch > right_patch) ? 1 : -1;
    }
    return 0;
}

static esp_err_t example_resolve_latest_firmware_url_from_manifest(const char *manifest_url, char *resolved_url, size_t resolved_url_size, char *resolved_version, size_t resolved_version_size)
{
    esp_err_t err = ESP_FAIL;
    const char *target_chip = example_get_target_chip_name();
    esp_http_client_config_t manifest_config = {
        .url = manifest_url,
        .timeout_ms = 10000,
        .keep_alive_enable = false,
    };
    esp_http_client_handle_t client = esp_http_client_init(&manifest_config);
    if (client == NULL) {
        ESP_LOGE(TAG, "Failed to create manifest HTTP client");
        return ESP_FAIL;
    }

    char *manifest = calloc(1, MANIFEST_MAX_SIZE + 1);
    if (manifest == NULL) {
        ESP_LOGE(TAG, "Failed to allocate manifest buffer");
        esp_http_client_cleanup(client);
        return ESP_ERR_NO_MEM;
    }

    if (esp_http_client_open(client, 0) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to open manifest URL: %s", manifest_url);
        goto cleanup;
    }

    int http_status = esp_http_client_fetch_headers(client);
    if (http_status < 0) {
        ESP_LOGE(TAG, "Failed to fetch manifest headers");
        goto cleanup;
    }

    int total_read = 0;
    while (total_read < MANIFEST_MAX_SIZE) {
        int read_len = esp_http_client_read(client, manifest + total_read, MANIFEST_MAX_SIZE - total_read);
        if (read_len < 0) {
            ESP_LOGE(TAG, "Failed to read manifest body");
            goto cleanup;
        }
        if (read_len == 0) {
            break;
        }
        total_read += read_len;
    }
    manifest[total_read] = '\0';

    char best_version[32] = {0};
    char best_url[OTA_URL_SIZE] = {0};
    char current_chip[32] = {0};
    char current_device_model[32] = {0};
    char current_version[32] = {0};
    char current_url[OTA_URL_SIZE] = {0};
    bool in_object = false;

    const char *cursor = manifest;
    while (*cursor != '\0') {
        char line[512];
        size_t line_len = 0;
        while (cursor[line_len] != '\0' && cursor[line_len] != '\n' && cursor[line_len] != '\r') {
            line_len++;
        }
        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1;
        }
        memcpy(line, cursor, line_len);
        line[line_len] = '\0';

        cursor += line_len;
        while (*cursor == '\n' || *cursor == '\r') {
            cursor++;
        }

        if (strchr(line, '{') != NULL) {
            in_object = true;
            current_chip[0] = '\0';
            current_device_model[0] = '\0';
            current_version[0] = '\0';
            current_url[0] = '\0';
        }

        if (in_object) {
            example_extract_json_string_value(line, "\"chip\"", current_chip, sizeof(current_chip));
            example_extract_json_string_value(line, "\"device_model\"", current_device_model, sizeof(current_device_model));
            example_extract_json_string_value(line, "\"version\"", current_version, sizeof(current_version));
            example_extract_json_string_value(line, "\"url\"", current_url, sizeof(current_url));
        }

        if (strchr(line, '}') != NULL && in_object) {
            const bool model_matches = (current_device_model[0] != '\0') && (strcmp(current_device_model, target_chip) == 0);
            const bool chip_matches_fallback = (current_device_model[0] == '\0') && (strcmp(current_chip, target_chip) == 0);
            const bool release_matches = model_matches || chip_matches_fallback;

            if (release_matches && current_version[0] != '\0' && current_url[0] != '\0') {
                if (best_version[0] == '\0' || example_compare_versions(current_version, best_version) > 0) {
                    strlcpy(best_version, current_version, sizeof(best_version));
                    strlcpy(best_url, current_url, sizeof(best_url));
                }
            }
            in_object = false;
        }
    }

    if (best_url[0] == '\0') {
        ESP_LOGE(TAG, "No matching firmware found in manifest for chip %s", target_chip);
        err = ESP_ERR_NOT_FOUND;
        goto cleanup;
    }

    strlcpy(resolved_url, best_url, resolved_url_size);
    if (resolved_version != NULL && resolved_version_size > 0) {
        strlcpy(resolved_version, best_version, resolved_version_size);
    }
    ESP_LOGI(TAG, "Resolved latest firmware for %s: %s (version %s)", target_chip, resolved_url, best_version);
    err = ESP_OK;

cleanup:
    free(manifest);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return err;
}

#ifdef CONFIG_EXAMPLE_ENABLE_OTA_RESUMPTION

#define NVS_NAMESPACE_OTA_RESUMPTION  "ota_resumption"
#define NVS_KEY_OTA_WR_LENGTH  "nvs_ota_wr_len"
#define NVS_KEY_SAVED_URL  "nvs_ota_url"

static esp_err_t example_ota_res_get_ota_written_len_from_nvs(const nvs_handle_t nvs_ota_resumption_handle, const char *client_ota_url, uint32_t *nvs_ota_wr_len)
{
    esp_err_t err;
    char saved_url[OTA_URL_SIZE] = {0};
    size_t url_len = sizeof(saved_url);

    *nvs_ota_wr_len = 0;

    
    err = nvs_get_str(nvs_ota_resumption_handle, NVS_KEY_SAVED_URL, saved_url, &url_len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGD(TAG, "Saved URL is not initialized yet!");
        return err;
    } else if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error reading saved URL (%s)", esp_err_to_name(err));
        return err;
    }

    
    if (strcmp(client_ota_url, saved_url) != 0) {
        ESP_LOGD(TAG, "URLs do not match. Restarting OTA from beginning.");
        return ESP_ERR_INVALID_STATE;
    }

    
    uint16_t saved_wr_len_kb = 0;
    err = nvs_get_u16(nvs_ota_resumption_handle, NVS_KEY_OTA_WR_LENGTH, &saved_wr_len_kb);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGD(TAG, "The write length is not initialized yet!");
        *nvs_ota_wr_len = 0;
        return err;
    } else if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error reading OTA write length (%s)", esp_err_to_name(err));
        return err;
    }

    
    *nvs_ota_wr_len = saved_wr_len_kb * 1024;

    return ESP_OK;
}

static esp_err_t example_ota_res_save_ota_cfg_to_nvs(const nvs_handle_t nvs_ota_resumption_handle, int nvs_ota_wr_len,  const char *client_ota_url)
{
    
    uint16_t wr_len_kb = nvs_ota_wr_len / 1024;

    
    ESP_RETURN_ON_ERROR(nvs_set_u16(nvs_ota_resumption_handle, NVS_KEY_OTA_WR_LENGTH, wr_len_kb), TAG, "Failed to set OTA write length");

    
    if (nvs_ota_wr_len) {
        char saved_url[OTA_URL_SIZE] = {0};
        size_t url_len = sizeof(saved_url);

        esp_err_t err = nvs_get_str(nvs_ota_resumption_handle, NVS_KEY_SAVED_URL, saved_url, &url_len);
        if (err == ESP_ERR_NVS_NOT_FOUND || strcmp(saved_url, client_ota_url) != 0) {
            
            ESP_RETURN_ON_ERROR(nvs_set_str(nvs_ota_resumption_handle, NVS_KEY_SAVED_URL, client_ota_url), TAG, "Failed to set URL in NVS");
        } else if (err != ESP_OK) {
            ESP_LOGE(TAG, "Error reading OTA URL");
            return err;
        }
    }

    ESP_RETURN_ON_ERROR(nvs_commit(nvs_ota_resumption_handle), TAG, "Failed to commit NVS");
    ESP_LOGD(TAG, "Saving state in NVS. Total image written so far : %d KB", wr_len_kb);
    return ESP_OK;
}

static esp_err_t example_ota_res_cleanup_ota_cfg_from_nvs(nvs_handle_t handle) {
    esp_err_t ret;

    
    ESP_GOTO_ON_ERROR(nvs_erase_all(handle), err, TAG, "Error in erasing NVS");
    ESP_GOTO_ON_ERROR(nvs_commit(handle), err, TAG, "Error in committing NVS");
    ret = ESP_OK;
err:
    nvs_close(handle);
    return ret;
}

#endif


static void event_handler(void* arg, esp_event_base_t event_base,
                          int32_t event_id, void* event_data)
{
    if (event_base == ESP_HTTPS_OTA_EVENT) {
        switch (event_id) {
            case ESP_HTTPS_OTA_START:
                ESP_LOGI(TAG, "OTA started");
                break;
            case ESP_HTTPS_OTA_CONNECTED:
                ESP_LOGI(TAG, "Connected to server");
                break;
            case ESP_HTTPS_OTA_GET_IMG_DESC:
                ESP_LOGI(TAG, "Reading Image Description");
                break;
            case ESP_HTTPS_OTA_VERIFY_CHIP_ID:
                ESP_LOGI(TAG, "Verifying chip id of new image: %d", *(esp_chip_id_t *)event_data);
                break;
            case ESP_HTTPS_OTA_VERIFY_CHIP_REVISION:
                ESP_LOGI(TAG, "Verifying chip revision of new image: %d", *(esp_chip_id_t *)event_data);
                break;
            case ESP_HTTPS_OTA_DECRYPT_CB:
                ESP_LOGI(TAG, "Callback to decrypt function");
                break;
            case ESP_HTTPS_OTA_WRITE_FLASH:
                ESP_LOGD(TAG, "Writing to flash: %d written", *(int *)event_data);
                break;
            case ESP_HTTPS_OTA_UPDATE_BOOT_PARTITION:
                ESP_LOGI(TAG, "Boot partition updated. Next Partition: %d", *(esp_partition_subtype_t *)event_data);
                break;
            case ESP_HTTPS_OTA_FINISH:
                ESP_LOGI(TAG, "OTA finish");
                break;
            case ESP_HTTPS_OTA_ABORT:
                ESP_LOGI(TAG, "OTA abort");
                break;
        }
    }
}

static esp_err_t validate_image_header(esp_app_desc_t *new_app_info)
{
    if (new_app_info == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_app_desc_t running_app_info;
    if (esp_ota_get_partition_description(running, &running_app_info) == ESP_OK) {
        ESP_LOGI(TAG, "Running firmware version: %s", running_app_info.version);
    }

#ifndef CONFIG_EXAMPLE_SKIP_VERSION_CHECK
    if (memcmp(new_app_info->version, running_app_info.version, sizeof(new_app_info->version)) == 0) {
        ESP_LOGW(TAG, "Current running version is the same as a new. We will not continue the update.");
        return ESP_FAIL;
    }
#endif

#ifdef CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK

    const uint32_t hw_sec_version = esp_efuse_read_secure_version();
    if (new_app_info->secure_version < hw_sec_version) {
        ESP_LOGW(TAG, "New firmware security version is less than eFuse programmed, %"PRIu32" < %"PRIu32, new_app_info->secure_version, hw_sec_version);
        return ESP_FAIL;
    }
#endif

    return ESP_OK;
}

static esp_err_t _http_client_init_cb(esp_http_client_handle_t http_client)
{
    esp_err_t err = ESP_OK;
    
    return err;
}

static esp_err_t example_http_ota_update(const char *ota_url)
{
    esp_err_t err = ESP_OK;
    const esp_partition_t *update_partition = esp_ota_get_next_update_partition(NULL);
    if (update_partition == NULL) {
        ESP_LOGE(TAG, "Failed to get next update partition");
        return ESP_FAIL;
    }

    esp_http_client_config_t config = {
        .url = ota_url,
        .timeout_ms = 10000,
        .keep_alive_enable = false,
    };

    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (client == NULL) {
        ESP_LOGE(TAG, "Failed to initialize HTTP client");
        return ESP_FAIL;
    }

    esp_ota_handle_t update_handle = 0;
    uint8_t *ota_buf = NULL;
    int binary_file_length = 0;

    ota_buf = malloc(4096);
    if (ota_buf == NULL) {
        ESP_LOGE(TAG, "Failed to allocate OTA buffer");
        err = ESP_ERR_NO_MEM;
        goto cleanup;
    }

    err = esp_http_client_open(client, 0);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to open HTTP connection: %s", esp_err_to_name(err));
        goto cleanup;
    }

    int content_length = esp_http_client_fetch_headers(client);
    if (content_length < 0) {
        ESP_LOGE(TAG, "Failed to fetch HTTP headers");
        err = ESP_FAIL;
        goto cleanup;
    }

    ESP_LOGI(TAG, "HTTP OTA image size: %d bytes", content_length);

    err = esp_ota_begin(update_partition, OTA_SIZE_UNKNOWN, &update_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_begin failed: %s", esp_err_to_name(err));
        goto cleanup;
    }

    while (1) {
        int data_read = esp_http_client_read(client, (char *)ota_buf, 4096);
        if (data_read < 0) {
            ESP_LOGE(TAG, "Error reading data from HTTP stream");
            err = ESP_FAIL;
            break;
        }
        if (data_read == 0) {
            break;
        }

        err = esp_ota_write(update_handle, ota_buf, data_read);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "esp_ota_write failed: %s", esp_err_to_name(err));
            break;
        }

        binary_file_length += data_read;
        ESP_LOGD(TAG, "Written image length: %d", binary_file_length);
    }

    if (err == ESP_OK) {
        err = esp_ota_end(update_handle);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "esp_ota_end failed: %s", esp_err_to_name(err));
            goto cleanup;
        }

        err = esp_ota_set_boot_partition(update_partition);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "esp_ota_set_boot_partition failed: %s", esp_err_to_name(err));
            goto cleanup;
        }
    } else {
        esp_ota_end(update_handle);
    }

cleanup:
    free(ota_buf);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return err;
}

void advanced_ota_example_task(void *pvParameter)
{
    ESP_LOGI(TAG, "Starting Advanced OTA example");

    esp_err_t err;
    esp_err_t ota_finish_err = ESP_OK;
    char ota_url[OTA_URL_SIZE] = {0};
    char latest_version[32] = {0};
    const char *ota_source_url = CONFIG_EXAMPLE_FIRMWARE_UPGRADE_URL;
    esp_app_desc_t running_app_info = {};
    const esp_partition_t *running = esp_ota_get_running_partition();
    if (running != NULL) {
        if (esp_ota_get_partition_description(running, &running_app_info) == ESP_OK) {
            ESP_LOGI(TAG, "Running firmware version: %s", running_app_info.version);
        }
    }

    if (strlen(CONFIG_EXAMPLE_FIRMWARE_MANIFEST_URL) > 0) {
        err = example_resolve_latest_firmware_url_from_manifest(CONFIG_EXAMPLE_FIRMWARE_MANIFEST_URL, ota_url, sizeof(ota_url), latest_version, sizeof(latest_version));
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to resolve latest firmware URL from manifest");
            vTaskDelete(NULL);
        }
        ota_source_url = ota_url;

        if (running_app_info.version[0] != '\0' && latest_version[0] != '\0') {
            const int cmp = example_compare_versions(latest_version, running_app_info.version);
            if (cmp <= 0) {
                ESP_LOGI(TAG, "Firmware is up to date (running=%s, latest=%s)", running_app_info.version, latest_version);
                vTaskDelete(NULL);
            }
        }
    } else {
        strlcpy(ota_url, CONFIG_EXAMPLE_FIRMWARE_UPGRADE_URL, sizeof(ota_url));
    }

    if (strncmp(ota_source_url, "http://", 7) == 0) {
        ESP_LOGI(TAG, "Using plain HTTP OTA path");
        err = example_http_ota_update(ota_source_url);
        if (err == ESP_OK) {
            ESP_LOGI(TAG, "HTTP OTA upgrade successful. Rebooting ...");
            vTaskDelay(1000 / portTICK_PERIOD_MS);
            esp_restart();
        }

        ESP_LOGE(TAG, "HTTP OTA upgrade failed 0x%x", err);
        vTaskDelete(NULL);
    }

    esp_http_client_config_t config = {
        .url = ota_source_url,
        .timeout_ms = 10000,
        .keep_alive_enable = false,
#ifdef CONFIG_EXAMPLE_ENABLE_PARTIAL_HTTP_DOWNLOAD
        .save_client_session = false,
#endif
    };

    if (strncmp(ota_source_url, "https://", 8) == 0) {
        config.cert_pem = (char *)server_cert_pem_start;
    }

#ifdef CONFIG_EXAMPLE_FIRMWARE_UPGRADE_URL_FROM_STDIN
    char url_buf[OTA_URL_SIZE];
    if (strcmp(config.url, "FROM_STDIN") == 0) {
        example_configure_stdin_stdout();
        fgets(url_buf, OTA_URL_SIZE, stdin);
        int len = strlen(url_buf);
        url_buf[len - 1] = '\0';
        config.url = url_buf;
    } else {
        ESP_LOGE(TAG, "Configuration mismatch: wrong firmware upgrade image url");
        abort();
    }
#endif

#ifdef CONFIG_EXAMPLE_SKIP_COMMON_NAME_CHECK
    config.skip_cert_common_name_check = true;
#endif

#ifdef CONFIG_EXAMPLE_ENABLE_OTA_RESUMPTION
    nvs_handle_t nvs_ota_resumption_handle;
    err = nvs_open(NVS_NAMESPACE_OTA_RESUMPTION, NVS_READWRITE, &nvs_ota_resumption_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error (%s) opening NVS handle!", esp_err_to_name(err));
        vTaskDelete(NULL);
    }

    uint32_t ota_wr_len = 0; 
    err = example_ota_res_get_ota_written_len_from_nvs(nvs_ota_resumption_handle, config.url, &ota_wr_len);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "Starting OTA from beginning");
    } else {
        ESP_LOGD(TAG, "OTA write length fetched successfully");
    }
#endif

    esp_https_ota_config_t ota_config = {
        .http_config = &config,
        .http_client_init_cb = _http_client_init_cb, 
#ifdef CONFIG_EXAMPLE_ENABLE_PARTIAL_HTTP_DOWNLOAD
        .partial_http_download = true,
        .max_http_request_size = CONFIG_EXAMPLE_HTTP_REQUEST_SIZE,
#endif
#ifdef CONFIG_EXAMPLE_ENABLE_OTA_RESUMPTION
        .ota_resumption = true,
        .ota_image_bytes_written = ota_wr_len,
#endif
    };

    esp_https_ota_handle_t https_ota_handle = NULL;
    err = esp_https_ota_begin(&ota_config, &https_ota_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "ESP HTTPS OTA Begin failed");
        vTaskDelete(NULL);
    }

    esp_app_desc_t app_desc = {};
    err = esp_https_ota_get_img_desc(https_ota_handle, &app_desc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_https_ota_get_img_desc failed");
        goto ota_end;
    }
    err = validate_image_header(&app_desc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "image header verification failed");
        goto ota_end;
    }

    while (1) {
        err = esp_https_ota_perform(https_ota_handle);
        if (err != ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
            break;
        }
      
        const size_t len = esp_https_ota_get_image_len_read(https_ota_handle);
        ESP_LOGD(TAG, "Image bytes read: %d", len);
#ifdef CONFIG_EXAMPLE_ENABLE_OTA_RESUMPTION
        err = example_ota_res_save_ota_cfg_to_nvs(nvs_ota_resumption_handle, len, config.url);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to save OTA config to NVS (%s).", esp_err_to_name(err));
        }
#endif
    }

    if (esp_https_ota_is_complete_data_received(https_ota_handle) != true) {
        
        ESP_LOGE(TAG, "Complete data was not received.");
    } else {
#ifdef CONFIG_EXAMPLE_ENABLE_OTA_RESUMPTION
        err = example_ota_res_cleanup_ota_cfg_from_nvs(nvs_ota_resumption_handle);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to clean up OTA config from NVS (%s).", esp_err_to_name(err));
        }
#endif
        ota_finish_err = esp_https_ota_finish(https_ota_handle);
        if ((err == ESP_OK) && (ota_finish_err == ESP_OK)) {
            ESP_LOGI(TAG, "ESP_HTTPS_OTA upgrade successful. Rebooting ...");
            vTaskDelay(1000 / portTICK_PERIOD_MS);
            esp_restart();
        } else {
            if (ota_finish_err == ESP_ERR_OTA_VALIDATE_FAILED) {
                ESP_LOGE(TAG, "Image validation failed, image is corrupted");
            }
            ESP_LOGE(TAG, "ESP_HTTPS_OTA upgrade failed 0x%x", ota_finish_err);
            vTaskDelete(NULL);
        }
    }

ota_end:
    esp_https_ota_abort(https_ota_handle);
    ESP_LOGE(TAG, "ESP_HTTPS_OTA upgrade failed");
    vTaskDelete(NULL);
}



void app_main(void)
{
    ESP_LOGI(TAG, "OTA example app_main start");
    
    esp_log_level_set("esp_tls", ESP_LOG_DEBUG);
    esp_log_level_set("esp_http_client", ESP_LOG_DEBUG);
    esp_log_level_set("transport_base", ESP_LOG_DEBUG);
    // Initialize NVS.
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
       
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK( err );

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    ESP_ERROR_CHECK(esp_event_handler_register(ESP_HTTPS_OTA_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL));
    
#if CONFIG_EXAMPLE_CONNECT_WIFI
    
    esp_wifi_set_ps(WIFI_PS_NONE);
#endif

 
#if CONFIG_EXAMPLE_CONNECT_WIFI
    ESP_LOGI(TAG, "Attempting to connect to Wi-Fi...");
    esp_err_t wifi_err = example_connect();
    if (wifi_err != ESP_OK) {
        ESP_LOGW(TAG, "Wi-Fi connection failed: %s", esp_err_to_name(wifi_err));
        ESP_LOGW(TAG, "Continuing without Wi-Fi - OTA URL must be provided via menuconfig or accessible via USB");
    }
#else
    ESP_LOGI(TAG, "Wi-Fi not configured");
#endif

#if defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)

    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state;
    if (esp_ota_get_state_partition(running, &ota_state) == ESP_OK) {
        if (ota_state == ESP_OTA_IMG_PENDING_VERIFY) {
            if (esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) {
                ESP_LOGI(TAG, "App is valid, rollback cancelled successfully");
            } else {
                ESP_LOGE(TAG, "Failed to cancel rollback");
            }
        }
    }
#endif

#if CONFIG_EXAMPLE_CONNECT_WIFI
#if !CONFIG_BT_ENABLED
   
    esp_wifi_set_ps(WIFI_PS_NONE);
#else

    esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
#endif // CONFIG_BT_ENABLED
#endif // CONFIG_EXAMPLE_CONNECT_WIFI

#if CONFIG_BT_CONTROLLER_ENABLED && (CONFIG_BT_BLE_ENABLED || CONFIG_BT_NIMBLE_ENABLED)
    ESP_ERROR_CHECK(esp_ble_helper_init());
#endif

    xTaskCreate(&advanced_ota_example_task, "advanced_ota_example_task", 1024 * 8, NULL, 5, NULL);
}
