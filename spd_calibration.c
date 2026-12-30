#include "spd_calibration.h"

#include <string.h>

static size_t align4(size_t n) { return (n + 3) & ~(size_t)3; }

static uint16_t conv_short(uint16_t v) {
	return (uint16_t)((v >> 8) | (v << 8));
}

static uint32_t conv_dword(uint32_t v) {
	return (v >> 24) |
		((v >> 8) & 0x0000ff00u) |
		((v << 8) & 0x00ff0000u) |
		(v << 24);
}

static void conv_short_buf(void *pBuf, size_t num) {
	uint8_t *p = (uint8_t *)pBuf;
	size_t i;

	if (!p || num == 0)
		return;
	for (i = 0; i < num; i++) {
		uint16_t v;
		memcpy(&v, p + i * 2, sizeof(v));
		v = conv_short(v);
		memcpy(p + i * 2, &v, sizeof(v));
	}
}

static void conv_dword_buf(void *pBuf, size_t num) {
	uint8_t *p = (uint8_t *)pBuf;
	size_t i;

	if (!p || num == 0)
		return;
	for (i = 0; i < num; i++) {
		uint32_t v;
		memcpy(&v, p + i * 4, sizeof(v));
		v = conv_dword(v);
		memcpy(p + i * 4, &v, sizeof(v));
	}
}

size_t spd_cali_expected_size(int is_td, uint16_t version) {
	if (!is_td) {
		switch (version) {
		case 0xFF0A: return align4(sizeof(va_calibration_param_T));
		case 0xFF0B: return align4(sizeof(vb_calibration_param_T));
		case 0xFF0C: return 0;
		default: return 0;
		}
	}
	switch (version) {
	case 3: return align4(sizeof(tdv3_td_calibration_T));
	case 4: return align4(sizeof(tdv4_td_calibration_T));
	case 5: return 0;
	default: return 0;
	}
}

static void gsm_cali_endian_conv_ver_a(va_calibration_param_T *para) {
	para->calibration_param_version = conv_short(para->calibration_param_version);
	conv_short_buf(&para->rf_param_dsp_use, sizeof(para->rf_param_dsp_use) / sizeof(uint16));
	para->misc_cal_mcu_use.batt_mV_per_4bits = conv_dword(para->misc_cal_mcu_use.batt_mV_per_4bits);
	para->misc_cal_mcu_use.clock_32k_cal_duration = conv_short(para->misc_cal_mcu_use.clock_32k_cal_duration);
	para->misc_cal_mcu_use.clock_32k_cal_interval = conv_short(para->misc_cal_mcu_use.clock_32k_cal_interval);
	para->mic_gain = (int16)conv_short((uint16)para->mic_gain);
	para->auxi_mic_gain = (int16)conv_short((uint16)para->auxi_mic_gain);
	para->PM_version = conv_short(para->PM_version);
	para->software_version = conv_short(para->software_version);
	para->station_num = conv_short(para->station_num);
	para->date = conv_dword(para->date);
	conv_dword_buf(&para->adc, sizeof(para->adc) / sizeof(uint32));
}

static void gsm_cali_endian_conv_ver_b(vb_calibration_param_T *para) {
	para->calibration_param_version = conv_short(para->calibration_param_version);
	conv_short_buf(&para->rf_param_dsp_use, sizeof(para->rf_param_dsp_use) / sizeof(uint16));
	para->misc_cal_mcu_use.batt_mV_per_4bits = conv_dword(para->misc_cal_mcu_use.batt_mV_per_4bits);
	para->misc_cal_mcu_use.clock_32k_cal_duration = conv_short(para->misc_cal_mcu_use.clock_32k_cal_duration);
	para->misc_cal_mcu_use.clock_32k_cal_interval = conv_short(para->misc_cal_mcu_use.clock_32k_cal_interval);
	para->mic_gain = (int16)conv_short((uint16)para->mic_gain);
	para->auxi_mic_gain = (int16)conv_short((uint16)para->auxi_mic_gain);
	para->PM_version = conv_short(para->PM_version);
	para->software_version = conv_short(para->software_version);
	para->station_num = conv_short(para->station_num);
	para->date = conv_dword(para->date);
	conv_dword_buf(&para->adc, sizeof(para->adc) / sizeof(uint32));
}

static void xtd_cali_endian_conv_ver3(tdv3_td_calibration_T *para) {
	conv_short_buf(&para->cali_version,
		(sizeof(*para) - sizeof(uint32) * (50 + 281) - 500 * sizeof(uint8)) / sizeof(uint16));
	conv_dword_buf(&para->rf_Register_Initial, (sizeof(uint32) * (50 + 281)) / sizeof(uint32));
}

static void xtd_cali_endian_conv_ver4(tdv4_td_calibration_T *para) {
	conv_short_buf(&para->cali_version, sizeof(*para) / sizeof(uint16));
}

void spd_cali_gsm_ver_a_to_a(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
	const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian) {
	int i;
	va_calibration_param_T para_modu, para_file;
	memcpy(&para_modu, pModuBuf + dwOffsetModu, sizeof(para_modu));
	memcpy(&para_file, pFileBuf + dwOffsetFile, sizeof(para_file));

	if (bFileBigEndian != bModuBigEndian)
		gsm_cali_endian_conv_ver_a(&para_modu);

	for (i = 0; i < va_NUM_TX_LEVEL; i++) {
		para_modu.rf_param_dsp_use.rf_gsm_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_gsm_param_dsp_use.RF_ramp_delta_timing[i];
		para_modu.rf_param_dsp_use.rf_dcs_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_dcs_param_dsp_use.RF_ramp_delta_timing[i];
		para_modu.rf_param_dsp_use.rf_pcs_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_pcs_param_dsp_use.RF_ramp_delta_timing[i];
		para_modu.rf_param_dsp_use.rf_gsm850_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_gsm850_param_dsp_use.RF_ramp_delta_timing[i];
	}

	memcpy(pFileBuf + dwOffsetFile, &para_modu, sizeof(para_modu));
}

void spd_cali_gsm_ver_b_to_b(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
	const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian) {
	int i;
	vb_calibration_param_T para_modu, para_file;
	memcpy(&para_modu, pModuBuf + dwOffsetModu, sizeof(para_modu));
	memcpy(&para_file, pFileBuf + dwOffsetFile, sizeof(para_file));

	if (bFileBigEndian != bModuBigEndian)
		gsm_cali_endian_conv_ver_b(&para_modu);

	for (i = 0; i < vb_NUM_TX_LEVEL; i++) {
		para_modu.rf_param_dsp_use.rf_gsm_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_gsm_param_dsp_use.RF_ramp_delta_timing[i];
		para_modu.rf_param_dsp_use.rf_dcs_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_dcs_param_dsp_use.RF_ramp_delta_timing[i];
		para_modu.rf_param_dsp_use.rf_pcs_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_pcs_param_dsp_use.RF_ramp_delta_timing[i];
		para_modu.rf_param_dsp_use.rf_gsm850_param_dsp_use.RF_ramp_delta_timing[i] =
			para_file.rf_param_dsp_use.rf_gsm850_param_dsp_use.RF_ramp_delta_timing[i];
	}

	memcpy(pFileBuf + dwOffsetFile, &para_modu, sizeof(para_modu));
}

void spd_cali_xtd_ver3_to3(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
	const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian) {
	tdv3_td_calibration_T para_modu, para_file;
	memcpy(&para_modu, pModuBuf + dwOffsetModu, sizeof(para_modu));
	memcpy(&para_file, pFileBuf + dwOffsetFile, sizeof(para_file));

	if (bFileBigEndian != bModuBigEndian)
		xtd_cali_endian_conv_ver3(&para_modu);

	para_file.rf_afc_dac = para_modu.rf_afc_dac;
	para_file.rf_afc_slope = para_modu.rf_afc_slope;
	memcpy(&para_file.agc_ctl_word[0], &para_modu.agc_ctl_word[0],
		(uint8_t *)&para_modu.agc_ctl_word[tdv3_AGC_CTL_LEN_QS3200 - 1] -
		(uint8_t *)&para_modu.agc_ctl_word[0] + sizeof(uint16));
	memcpy(&para_file.agc_gain_word[0], &para_modu.agc_gain_word[0],
		(uint8_t *)&para_modu.agc_gain_word[tdv3_AGC_GAIN_LEN_QS3200 - 1] -
		(uint8_t *)&para_modu.agc_gain_word[0] + sizeof(uint16));
	memcpy(&para_file.TDPA_APC_control_word_index[0], &para_modu.TDPA_APC_control_word_index[0],
		(uint8_t *)&para_modu.TDPA_APC_control_word_index[tdv3_APC_CTL_LEN_QS3200 - 1] -
		(uint8_t *)&para_modu.TDPA_APC_control_word_index[0] + sizeof(uint16));

	memcpy(pFileBuf + dwOffsetFile, &para_file, sizeof(para_file));
}

void spd_cali_xtd_ver4_to4(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
	const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian) {
	tdv4_td_calibration_T para_modu, para_file;
	memcpy(&para_modu, pModuBuf + dwOffsetModu, sizeof(para_modu));
	memcpy(&para_file, pFileBuf + dwOffsetFile, sizeof(para_file));
	(void)para_file;

	if (bFileBigEndian != bModuBigEndian)
		xtd_cali_endian_conv_ver4(&para_modu);

	memcpy(pFileBuf + dwOffsetFile, &para_modu, sizeof(para_modu));
}
