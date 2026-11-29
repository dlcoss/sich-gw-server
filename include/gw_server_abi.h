#ifndef GW_SERVER_ABI_H
#define GW_SERVER_ABI_H

/*
 * Clean-Room External Binary ABI for GW_Server.DLL (Win32 x86, __cdecl)
 * Derived strictly from docs/specs/GW_SERVER_CLEAN_SPEC.md (CC0 1.0).
 * License: MIT
 */

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define GW_CDECL __cdecl
#else
#define GW_CDECL
#endif

/* Status codes returned by GW_GetRequestResult */
#define GW_REQ_PENDING   0UL
#define GW_REQ_DONE      128UL
#define GW_REQ_ERROR     0xFFFFFFFFUL

#if defined(SICH_MSVC_CPP_EXPORTS) && !defined(__cplusplus)
#define GW_InitAll          sich_c_GW_InitAll
#define GW_SendRequest      sich_c_GW_SendRequest
#define GW_GetRequestResult sich_c_GW_GetRequestResult
#define GW_Process          sich_c_GW_Process
#define GW_CloseRequest     sich_c_GW_CloseRequest
#define GW_CloseAll         sich_c_GW_CloseAll
#endif

int           GW_CDECL GW_InitAll(void);
unsigned long GW_CDECL GW_SendRequest(char* data, int size);
unsigned long GW_CDECL GW_GetRequestResult(unsigned long handle, char** out_data, int* out_size);
void          GW_CDECL GW_Process(void);
void          GW_CDECL GW_CloseRequest(unsigned long handle);
void          GW_CDECL GW_CloseAll(void);

#ifdef __cplusplus
}
#endif

#endif /* GW_SERVER_ABI_H */
