/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// GeckoW10m: mozglue's share of the Store's "Supported APIs" rule.
//
// A Store app may only import functions on the UWP list. mozglue imported
// twenty-one that are not, and each falls in one of two kinds:
//
//  - ntdll helpers that kernel32 offers under an allowed name, doing the same
//    work: these are reimplemented here, on the allowed name;
//  - desktop-only work this port never does -- the pre-XUL skeleton window,
//    symbolising stacks with dbghelp, registering with WER for the crash
//    reporter, listing modules for the profiler -- which now fails up front,
//    the way it would on a device without the library.
//
// Both are defined under the names the callers link against: the function
// itself and its __imp_ pointer, so a dllimport call and a plain one both bind
// here and the import never reaches the table. Answering every signature with
// a nullary stub relies on the caller removing its own arguments, which is
// true of 32-bit ARM, x64 and ARM64, and not of x86.

#include <windows.h>

#include <string.h>

#if !defined(_M_ARM) && !defined(_M_X64) && !defined(_M_ARM64)
#  error "nullary stubs need a caller-cleans calling convention"
#endif

#define W10M_DEFINE_IMPORT(name, impl)                                    \
  extern "C" const void* const w10m_imp_##name __asm__("__imp_" #name) = \
      reinterpret_cast<const void*>(&impl)

#define W10M_STUB(name, impl)                                    \
  extern "C" decltype(impl) w10m_fn_##name __asm__(#name);        \
  extern "C" decltype(impl) w10m_fn_##name                        \
      __attribute__((alias(#impl)));                              \
  W10M_DEFINE_IMPORT(name, impl)

namespace {

constexpr LONG kStatusSuccess = 0;
constexpr LONG kStatusNotImplemented = static_cast<LONG>(0xC0000002);
constexpr LONG kStatusInvalidParameter = static_cast<LONG>(0xC000000D);
constexpr LONG kStatusNoMemory = static_cast<LONG>(0xC0000017);
constexpr LONG kStatusNameTooLong = static_cast<LONG>(0xC0000106);

struct CountedString {
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
};

}  // namespace

extern "C" {

// ---- Desktop-only work this port never does -------------------------------

INT_PTR w10m_mozglue_ret0() { return 0; }
LONGLONG w10m_mozglue_ret0_64() { return 0; }
HRESULT w10m_mozglue_not_impl() { return E_NOTIMPL; }

// ---- ntdll, on kernel32's allowed names ----------------------------------

PVOID NTAPI w10m_RtlAllocateHeap(PVOID aHeap, ULONG aFlags, SIZE_T aSize) {
  return ::HeapAlloc(aHeap, aFlags, aSize);
}

PVOID NTAPI w10m_RtlReAllocateHeap(PVOID aHeap, ULONG aFlags, PVOID aMem,
                                   SIZE_T aSize) {
  return ::HeapReAlloc(aHeap, aFlags, aMem, aSize);
}

BOOLEAN NTAPI w10m_RtlFreeHeap(PVOID aHeap, ULONG aFlags, PVOID aMem) {
  return ::HeapFree(aHeap, aFlags, aMem) ? TRUE : FALSE;
}

VOID NTAPI w10m_RtlSetLastWin32Error(DWORD aError) { ::SetLastError(aError); }

// The statuses mozglue itself produces or checks for, and the NTSTATUS form
// of a Win32 error. Anything else maps to what ntdll answers for a status it
// has no translation for.
ULONG NTAPI w10m_RtlNtStatusToDosError(LONG aStatus) {
  switch (static_cast<ULONG>(aStatus)) {
    case 0x00000000: return ERROR_SUCCESS;
    case 0x80000005: return ERROR_MORE_DATA;            // BUFFER_OVERFLOW
    case 0xC0000002: return ERROR_INVALID_FUNCTION;     // NOT_IMPLEMENTED
    case 0xC0000004: return ERROR_BAD_LENGTH;           // INFO_LENGTH_MISMATCH
    case 0xC0000005: return ERROR_NOACCESS;             // ACCESS_VIOLATION
    case 0xC0000008: return ERROR_INVALID_HANDLE;
    case 0xC000000D: return ERROR_INVALID_PARAMETER;
    case 0xC0000017: return ERROR_NOT_ENOUGH_MEMORY;    // NO_MEMORY
    case 0xC0000022: return ERROR_ACCESS_DENIED;
    case 0xC0000023: return ERROR_INSUFFICIENT_BUFFER;  // BUFFER_TOO_SMALL
    case 0xC0000034: return ERROR_FILE_NOT_FOUND;       // OBJECT_NAME_NOT_FOUND
    case 0xC0000106: return ERROR_FILENAME_EXCED_RANGE; // NAME_TOO_LONG
    case 0xC00000BB: return ERROR_NOT_SUPPORTED;
  }
  if ((static_cast<ULONG>(aStatus) & 0xFFFF0000) == 0xC0070000) {
    return static_cast<ULONG>(aStatus) & 0xFFFF;  // FACILITY_NTWIN32
  }
  return ERROR_MR_MID_NOT_FOUND;
}

LONG NTAPI w10m_RtlDuplicateUnicodeString(ULONG aFlags,
                                          const CountedString* aSource,
                                          CountedString* aDest) {
  constexpr ULONG kNullTerminate = 1;
  constexpr ULONG kAllocateNullString = 2;
  if (!aSource || !aDest || (aFlags & ~(kNullTerminate | kAllocateNullString)) ||
      (aSource->Length & 1) || aSource->Length > aSource->MaximumLength) {
    return kStatusInvalidParameter;
  }
  const SIZE_T length = aSource->Length;
  if (!length && aFlags != (kNullTerminate | kAllocateNullString)) {
    aDest->Length = aDest->MaximumLength = 0;
    aDest->Buffer = nullptr;
    return kStatusSuccess;
  }
  const SIZE_T size = length + ((aFlags & kNullTerminate) ? sizeof(WCHAR) : 0);
  if (size > 0xFFFF) {
    return kStatusNameTooLong;
  }
  auto* buffer = static_cast<PWSTR>(::HeapAlloc(::GetProcessHeap(), 0, size));
  if (!buffer) {
    return kStatusNoMemory;
  }
  if (length) {
    memcpy(buffer, aSource->Buffer, length);
  }
  if (aFlags & kNullTerminate) {
    buffer[length / sizeof(WCHAR)] = L'\0';
  }
  aDest->Length = static_cast<USHORT>(length);
  aDest->MaximumLength = static_cast<USHORT>(size);
  aDest->Buffer = buffer;
  return kStatusSuccess;
}

// ntdll frees these from the process heap too, so a string either side made
// can be freed by either.
VOID NTAPI w10m_RtlFreeUnicodeString(CountedString* aString) {
  if (aString && aString->Buffer) {
    ::HeapFree(::GetProcessHeap(), 0, aString->Buffer);
    aString->Buffer = nullptr;
    aString->Length = aString->MaximumLength = 0;
  }
}

// Basic information is VirtualQueryEx's whole job. The backing file's name is
// not something an app may ask for; its callers treat that as unknown.
LONG NTAPI w10m_NtQueryVirtualMemory(HANDLE aProcess, PVOID aAddress,
                                     int aInfoClass, PVOID aInfo,
                                     SIZE_T aInfoLength,
                                     PSIZE_T aReturnLength) {
  constexpr int kMemoryBasicInformation = 0;
  if (aInfoClass != kMemoryBasicInformation) {
    return kStatusNotImplemented;
  }
  const SIZE_T written = ::VirtualQueryEx(
      aProcess, aAddress, static_cast<PMEMORY_BASIC_INFORMATION>(aInfo),
      aInfoLength);
  if (!written) {
    return aInfoLength < sizeof(MEMORY_BASIC_INFORMATION)
               ? static_cast<LONG>(0xC0000004)  // INFO_LENGTH_MISMATCH
               : kStatusInvalidParameter;
  }
  if (aReturnLength) {
    *aReturnLength = written;
  }
  return kStatusSuccess;
}

}  // extern "C"

W10M_STUB(RtlAllocateHeap, w10m_RtlAllocateHeap);
W10M_STUB(RtlReAllocateHeap, w10m_RtlReAllocateHeap);
W10M_STUB(RtlFreeHeap, w10m_RtlFreeHeap);
W10M_STUB(RtlSetLastWin32Error, w10m_RtlSetLastWin32Error);
W10M_STUB(RtlNtStatusToDosError, w10m_RtlNtStatusToDosError);
W10M_STUB(RtlDuplicateUnicodeString, w10m_RtlDuplicateUnicodeString);
W10M_STUB(RtlFreeUnicodeString, w10m_RtlFreeUnicodeString);
W10M_STUB(NtQueryVirtualMemory, w10m_NtQueryVirtualMemory);

// The pre-XUL skeleton window: never created here.
W10M_STUB(DefWindowProcW, w10m_mozglue_ret0);
W10M_STUB(PeekMessageW, w10m_mozglue_ret0);

// Stack symbolisation: no symbols ship, and the session never starts.
W10M_STUB(SymSetOptions, w10m_mozglue_ret0);
W10M_STUB(SymInitializeW, w10m_mozglue_ret0);
W10M_STUB(SymFromAddr, w10m_mozglue_ret0);
W10M_STUB(SymGetLineFromAddr64, w10m_mozglue_ret0);
W10M_STUB(SymGetModuleInfo64, w10m_mozglue_ret0);
W10M_STUB(SymLoadModule64, w10m_mozglue_ret0_64);
W10M_STUB(EnumerateLoadedModules64, w10m_mozglue_ret0);

// WER runtime-exception module: the crash reporter is not built.
W10M_STUB(WerRegisterRuntimeExceptionModule, w10m_mozglue_not_impl);
W10M_STUB(WerUnregisterRuntimeExceptionModule, w10m_mozglue_not_impl);

// The profiler's list of loaded modules and their versions.
W10M_STUB(K32EnumProcessModules, w10m_mozglue_ret0);
W10M_STUB(GetFileVersionInfoSizeW, w10m_mozglue_ret0);
