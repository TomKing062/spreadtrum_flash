#ifndef SPD_CALIBRATION_H
#define SPD_CALIBRATION_H

#ifdef __cplusplus
extern "C" {
#endif
#include <stdint.h>

#ifndef uint8
	typedef unsigned char uint8;
#endif
#ifndef uint16
	typedef unsigned short uint16;
#endif
#ifndef uint32
	typedef unsigned int uint32;
#endif
#ifndef int8
	typedef char int8;
#endif
#ifndef int16
	typedef short int16;
#endif

#define va_NUM_TEMP_BANDS (5)
#define va_NUM_RAMP_RANGES (16)
#define va_NUM_TX_LEVEL (16)
#define va_NUM_RAMP_POINTS (20)
#define va_NUM_GSM_ARFCN_BANDS (6)
#define va_NUM_DCS_ARFCN_BANDS (8)
#define va_NUM_PCS_ARFCN_BANDS (7)
#define va_NUM_GSM850_ARFCN_BANDS (6)
#define va_MAX_COMPENSATE_POINT (75)

	typedef struct
	{
		int16 stage0[va_NUM_RAMP_POINTS];
		int16 stage1[va_NUM_RAMP_POINTS];
		int16 stage2[va_NUM_RAMP_POINTS];
		int16 stage3[va_NUM_RAMP_POINTS];
		int16 stage4[va_NUM_RAMP_POINTS];
		int16 stage5[va_NUM_RAMP_POINTS];
		int16 stage6[va_NUM_RAMP_POINTS];
		int16 stage7[va_NUM_RAMP_POINTS];
		int16 stage8[va_NUM_RAMP_POINTS];
		int16 stage9[va_NUM_RAMP_POINTS];
		int16 stage10[va_NUM_RAMP_POINTS];
		int16 stage11[va_NUM_RAMP_POINTS];
		int16 stage12[va_NUM_RAMP_POINTS];
		int16 stage13[va_NUM_RAMP_POINTS];
		int16 stage14[va_NUM_RAMP_POINTS];
		int16 stage15[va_NUM_RAMP_POINTS];
	} va_RF_ramp_table_T;

	typedef struct
	{
		uint16 slope_length;
		uint16 cdac;
		uint16 cafc;
		uint16 slope_struct[3][17];
	} va_RF_aero2_AFC_T;

	typedef struct
	{
		uint16 is_using_si4134;
		uint16 si4134_coarse_13m;
		uint16 afc_center;
		uint16 afc_slope_per_6bits;
	} va_RF_aero1_AFC_T;

	typedef struct
	{
		va_RF_aero1_AFC_T rf_aero1_afc_struct;
		int16 osci_temp_comp_in_dac[va_NUM_TEMP_BANDS];
		va_RF_aero2_AFC_T rf_aero2_afc_struct;
	} va_RF_param_common_DSP_use_T;

	typedef struct
	{
		int16 rf_ramp_param_constant_up[va_NUM_RAMP_RANGES];
		int16 rf_ramp_param_constant_down[va_NUM_RAMP_RANGES];
		int16 rf_ramp_up_param_num;
		int16 rf_ramp_down_param_num;
		int16 reserved[64 - 2 * va_NUM_RAMP_RANGES - 1 - 1];
		int16 TX_compensate_boundary_arfcn_index[4];
		int16 RF_ramppwr_step_factor[5][va_NUM_TX_LEVEL];
		int16 RF_ramp_delta_timing[va_NUM_TX_LEVEL];
		int16 RF_ramp_PA_power_on_duration[va_NUM_TX_LEVEL];
		int16 reserved1[9];
		int16 temperature_RX_compensate_boundary_ADC[4];
		int16 temperature_RX_compensate_value[5];
		int16 temperature_TX_compensate_boundary_ADC[4];
		int16 temperature_TX_rampwr_step_factor[5];
		int16 ramp_switch_level;
		uint16 afc_alg_bias;
		uint16 agc_ctrl_word[91];
		int16 max_rf_gain_index;
		int16 reserve_for_future[20];
		int16 RX_compensate_value[va_MAX_COMPENSATE_POINT];
		va_RF_ramp_table_T RF_ramp_table;
	} va_RF_param_band_DSP_use_T;

	typedef struct
	{
		va_RF_param_common_DSP_use_T rf_common_param_dsp_use;
		va_RF_param_band_DSP_use_T rf_gsm_param_dsp_use;
		va_RF_param_band_DSP_use_T rf_dcs_param_dsp_use;
		va_RF_param_band_DSP_use_T rf_pcs_param_dsp_use;
		va_RF_param_band_DSP_use_T rf_gsm850_param_dsp_use;
	} va_RF_param_DSP_use_T;

	typedef struct
	{
		int8 rx_whole_band_comp_gsm[va_NUM_GSM_ARFCN_BANDS];
		int8 rx_whole_band_comp_dcs[va_NUM_DCS_ARFCN_BANDS];
		int8 rx_whole_band_comp_pcs[va_NUM_PCS_ARFCN_BANDS];
		int8 rx_whole_band_comp_gsm850[va_NUM_GSM850_ARFCN_BANDS];
		int8 pa_GSM_temp_comp[va_NUM_TEMP_BANDS];
		int8 pa_DCS_temp_comp[va_NUM_TEMP_BANDS];
		int8 pa_PCS_temp_comp[va_NUM_TEMP_BANDS];
		int8 pa_GSM850_temp_comp[va_NUM_TEMP_BANDS];
		int8 rxlev_GSM_temp_comp[va_NUM_TEMP_BANDS];
		int8 rxlev_DCS_temp_comp[va_NUM_TEMP_BANDS];
		int8 rxlev_PCS_temp_comp[va_NUM_TEMP_BANDS];
		int8 rxlev_GSM850_temp_comp[va_NUM_TEMP_BANDS];
		int8 pa_GSM_vcc_comp_threshold;
		int8 pa_GSM_vcc_comp_step;
		int8 pa_DCS_vcc_comp_threshold;
		int8 pa_DCS_vcc_comp_step;
		int8 pa_PCS_vcc_comp_threshold;
		int8 pa_PCS_vcc_comp_step;
		int8 pa_GSM850_vcc_comp_threshold;
		int8 pa_GSM850_vcc_comp_step;
	} va_RF_param_MCU_use_T;

	typedef struct
	{
		uint32 batt_mV_per_4bits;
		uint16 clock_32k_cal_interval;
		uint16 clock_32k_cal_duration;
	} va_Misc_cal_MCU_use_T;

	typedef struct
	{
		uint32 adc[2];
		uint32 battery[2];
		uint32 reserved[8];
	} va_ADC_T;

	typedef struct
	{
		uint16 calibration_param_version;
		va_RF_param_DSP_use_T rf_param_dsp_use;
		va_RF_param_MCU_use_T rf_param_mcu_use;
		va_Misc_cal_MCU_use_T misc_cal_mcu_use;
		int16 mic_gain;
		int16 auxi_mic_gain;
		uint16 PM_version;
		uint16 software_version;
		uint16 station_num;
		uint8 operate_code[16];
		uint32 date;
		va_ADC_T adc;
	} va_calibration_param_T;

#define vb_NUM_TEMP_BANDS (5)
#define vb_NUM_RAMP_RANGES (16)
#define vb_NUM_TX_LEVEL (16)
#define vb_NUM_RAMP_POINTS (20)
#define vb_NUM_GSM_ARFCN_BANDS (6)
#define vb_NUM_DCS_ARFCN_BANDS (8)
#define vb_NUM_PCS_ARFCN_BANDS (7)
#define vb_NUM_GSM850_ARFCN_BANDS (6)
#define vb_MAX_COMPENSATE_POINT (75)

	typedef struct
	{
		int16 stage0[vb_NUM_RAMP_POINTS];
		int16 stage1[vb_NUM_RAMP_POINTS];
		int16 stage2[vb_NUM_RAMP_POINTS];
		int16 stage3[vb_NUM_RAMP_POINTS];
		int16 stage4[vb_NUM_RAMP_POINTS];
		int16 stage5[vb_NUM_RAMP_POINTS];
		int16 stage6[vb_NUM_RAMP_POINTS];
		int16 stage7[vb_NUM_RAMP_POINTS];
		int16 stage8[vb_NUM_RAMP_POINTS];
		int16 stage9[vb_NUM_RAMP_POINTS];
		int16 stage10[vb_NUM_RAMP_POINTS];
		int16 stage11[vb_NUM_RAMP_POINTS];
		int16 stage12[vb_NUM_RAMP_POINTS];
		int16 stage13[vb_NUM_RAMP_POINTS];
		int16 stage14[vb_NUM_RAMP_POINTS];
		int16 stage15[vb_NUM_RAMP_POINTS];
	} vb_RF_ramp_table_T;

	typedef struct
	{
		uint16 slope_length;
		uint16 cdac;
		uint16 cafc;
		uint16 slope_struct[3][17];
	} vb_RF_aero2_AFC_T;

	typedef struct
	{
		uint16 is_using_si4134;
		uint16 si4134_coarse_13m;
		uint16 afc_center;
		uint16 afc_slope_per_6bits;
	} vb_RF_aero1_AFC_T;

	typedef struct
	{
		vb_RF_aero1_AFC_T rf_aero1_afc_struct;
		int16 osci_temp_comp_in_dac[vb_NUM_TEMP_BANDS];
		vb_RF_aero2_AFC_T rf_aero2_afc_struct;
	} vb_RF_param_common_DSP_use_T;

	typedef struct
	{
		int16 rf_ramp_param_constant_up[vb_NUM_RAMP_RANGES];
		int16 rf_ramp_param_constant_down[vb_NUM_RAMP_RANGES];
		int16 rf_ramp_up_param_num;
		int16 rf_ramp_down_param_num;
		int16 reserved[64 - 2 * vb_NUM_RAMP_RANGES - 1 - 1];
		int16 TX_compensate_boundary_arfcn_index[4];
		int16 RF_ramppwr_step_factor[5][vb_NUM_TX_LEVEL];
		int16 RF_ramp_delta_timing[vb_NUM_TX_LEVEL];
		int16 RF_ramp_PA_power_on_duration[vb_NUM_TX_LEVEL];
		int16 reserved1[9];
		int16 temperature_RX_compensate_boundary_ADC[4];
		int16 temperature_RX_compensate_value[5];
		int16 temperature_TX_compensate_boundary_ADC[4];
		int16 temperature_TX_rampwr_step_factor[5];
		int16 ramp_switch_level;
		uint16 afc_alg_bias;
		uint16 agc_ctrl_word[91];
		int16 max_rf_gain_index;
		uint16 agc_ctrl_word_div[91];
		int16 max_rf_gain_index_div;
		int16 reserve_for_future[20];
		int16 RX_compensate_value[vb_MAX_COMPENSATE_POINT];
		int16 rssi_campensate_div[vb_MAX_COMPENSATE_POINT];
		int16 reserved2;
		vb_RF_ramp_table_T RF_ramp_table;
	} vb_RF_param_band_DSP_use_T;

	typedef struct
	{
		vb_RF_param_common_DSP_use_T rf_common_param_dsp_use;
		vb_RF_param_band_DSP_use_T rf_gsm_param_dsp_use;
		vb_RF_param_band_DSP_use_T rf_dcs_param_dsp_use;
		vb_RF_param_band_DSP_use_T rf_pcs_param_dsp_use;
		vb_RF_param_band_DSP_use_T rf_gsm850_param_dsp_use;
	} vb_RF_param_DSP_use_T;

	typedef struct
	{
		int8 rx_whole_band_comp_gsm[vb_NUM_GSM_ARFCN_BANDS];
		int8 rx_whole_band_comp_dcs[vb_NUM_DCS_ARFCN_BANDS];
		int8 rx_whole_band_comp_pcs[vb_NUM_PCS_ARFCN_BANDS];
		int8 rx_whole_band_comp_gsm850[vb_NUM_GSM850_ARFCN_BANDS];
		int8 pa_GSM_temp_comp[vb_NUM_TEMP_BANDS];
		int8 pa_DCS_temp_comp[vb_NUM_TEMP_BANDS];
		int8 pa_PCS_temp_comp[vb_NUM_TEMP_BANDS];
		int8 pa_GSM850_temp_comp[vb_NUM_TEMP_BANDS];
		int8 rxlev_GSM_temp_comp[vb_NUM_TEMP_BANDS];
		int8 rxlev_DCS_temp_comp[vb_NUM_TEMP_BANDS];
		int8 rxlev_PCS_temp_comp[vb_NUM_TEMP_BANDS];
		int8 rxlev_GSM850_temp_comp[vb_NUM_TEMP_BANDS];
		int8 pa_GSM_vcc_comp_threshold;
		int8 pa_GSM_vcc_comp_step;
		int8 pa_DCS_vcc_comp_threshold;
		int8 pa_DCS_vcc_comp_step;
		int8 pa_PCS_vcc_comp_threshold;
		int8 pa_PCS_vcc_comp_step;
		int8 pa_GSM850_vcc_comp_threshold;
		int8 pa_GSM850_vcc_comp_step;
	} vb_RF_param_MCU_use_T;

	typedef struct
	{
		uint32 batt_mV_per_4bits;
		uint16 clock_32k_cal_interval;
		uint16 clock_32k_cal_duration;
	} vb_Misc_cal_MCU_use_T;

	typedef struct
	{
		uint32 adc[2];
		uint32 battery[2];
		uint32 reserved[8];
	} vb_ADC_T;

	typedef struct
	{
		uint16 calibration_param_version;
		vb_RF_param_DSP_use_T rf_param_dsp_use;
		vb_RF_param_MCU_use_T rf_param_mcu_use;
		vb_Misc_cal_MCU_use_T misc_cal_mcu_use;
		int16 mic_gain;
		int16 auxi_mic_gain;
		uint16 PM_version;
		uint16 software_version;
		uint16 station_num;
		uint8 operate_code[16];
		uint32 date;
		vb_ADC_T adc;
	} vb_calibration_param_T;

#define tdv3_AGC_GAIN_LEN_QS3200 (1495)
#define tdv3_AGC_CTL_LEN_QS3200 (115)
#define tdv3_APC_CTL_LEN_QS3200 (1300)
#define tdv3_AGC_COMP_LEN_QS3200 (61)
#define tdv3_APC_COMP_LEN_QS3200 (613)

	typedef struct
	{
		uint16 cali_version;
		uint16 antenna_switch_pin_control;
		uint16 Antenna_switch_truth_table[8];
		uint16 rf_afc_dac;
		uint16 rf_afc_slope;
		uint16 agc_ctl_word[tdv3_AGC_CTL_LEN_QS3200];
		uint16 agc_gain_word[tdv3_AGC_GAIN_LEN_QS3200];
		uint16 AGC_compensation[tdv3_AGC_COMP_LEN_QS3200];
		uint16 tdpa_pin_control;
		uint16 TDPA_APC_control_word_index[tdv3_APC_CTL_LEN_QS3200];
		uint16 APC_compensation[tdv3_APC_COMP_LEN_QS3200];
		uint16 rf_register_num;
		uint32 rf_Register_Initial[50];
		uint32 rf_action_tbl[281];
		uint8 reserved[500];
	} tdv3_td_calibration_T;

#define tdv4_AGC_GAIN_LEN_QS3200 (2875)
#define tdv4_APC_CTL_LEN_QS3200 (2500)

	typedef struct
	{
		uint16 cali_version;
		uint16 rf_afc_dac;
		uint16 rf_afc_slope;
		uint16 slope_length;
		uint16 CDAC;
		uint16 CAFC;
		uint16 agc_gain_word[tdv4_AGC_GAIN_LEN_QS3200];
		uint16 TDPA_APC_control_word_index[tdv4_APC_CTL_LEN_QS3200];
	} tdv4_td_calibration_T;



#define SPD_CALI_GSM_ITEM_ID 0x0002
#define SPD_CALI_TD_ITEM_ID 0x0516
#define SPD_CALI_GSM_VA_POLICY 0

	/* 校准 item 在指定版本下的期望长度（4 字节对齐）；未知版本返回 0。
	 * is_td = 0：GSM（Ver A/B/C）；is_td = 1：TD（Ver 3/4/5）。 */
	size_t spd_cali_expected_size(int is_td, uint16_t version);

	/* pFileBuf：新镜像中的 item 数据；pModuBuf：旧镜像中的 item 数据。
	 * bFileBigEndian / bModuBigEndian：对应数据的 NAND/NV item 表端序。
	 * 转换结果写回 pFileBuf + dwOffsetFile。 */
	void spd_cali_gsm_ver_a_to_a(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
		const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian);
	void spd_cali_gsm_ver_b_to_b(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
		const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian);
	void spd_cali_xtd_ver3_to3(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
		const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian);
	void spd_cali_xtd_ver4_to4(uint8_t *pFileBuf, size_t dwOffsetFile, int bFileBigEndian,
		const uint8_t *pModuBuf, size_t dwOffsetModu, int bModuBigEndian);

#ifdef __cplusplus
}
#endif

#endif /* SPD_CALIBRATION_H */
