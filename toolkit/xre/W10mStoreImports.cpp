/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// GeckoW10m: xul's share of the Store's "Supported APIs" rule.
//
// A Store app may only import functions on the UWP list, and xul imported
// four hundred and sixty-one that are not. A trace of both phones through a
// session of ordinary browsing -- every delay-loaded call the engine made,
// and every import the device does not have -- sorts them into four kinds:
//
//  - not on the device at all. Bootstrap.cpp's delay-load hook has been
//    answering these at run time with a stub; they are answered here at link
//    time with the very same stub, and the same line in the substitution log,
//    so nothing about them changes but the import table;
//  - on the device, and reachable, with an allowed function that does the
//    same work: reimplemented here on the allowed one. Some of those are
//    Win32 calls answered over WinRT -- interface change notification over
//    NetworkInformation, the display power request over DisplayRequest --
//    and some are the NT file calls Rust's std makes, answered over
//    CreateFile2, ReadFile and WriteFile. The screen's device context answers
//    from what the shell read of DisplayInformation, and the known folders
//    are the app container's own;
//  - on the device, and desktop-only work this port never does -- MSI,
//    services, the shell's file dialogs and tray, HID, job objects: failed up
//    front, the way they would on a device without the library, and logged
//    on first use to the substitution log as "store!<function>";
//  - what the engine needs working and no allowed function replaces. Those
//    are left imported and listed in the port's notes; this file does not
//    touch them.
//
// Each is defined under the names the callers link against, the function
// itself and its __imp_ pointer, so a dllimport call and a plain one both
// bind here and the import never reaches the table. Answering every signature
// with a nullary stub relies on the caller removing its own arguments, which
// is true of 32-bit ARM, x64 and ARM64, and not of x86.
//
// Six of user32's display functions -- GetSystemMetrics and its kin -- are
// allowed from the api-ms-win-ntuser-sysparams API set, not from user32;
// toolkit/library/build links xul against a generated import library for
// that set so they are imported from there instead.

#include <windows.h>
#include <bcrypt.h>
#include <pathcch.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.networking.connectivity.h>
#include <windows.system.display.h>

#include <new>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if !defined(_M_ARM) && !defined(_M_X64) && !defined(_M_ARM64)
#  error "nullary stubs need a caller-cleans calling convention"
#endif

extern "C" void GeckoW10mRecordStub(const char* aDll, const char* aProc);
extern "C" void GeckoW10mNote(const char* aText);
extern "C" DWORD WINAPI GeckoW10mStoreMsgWaitForMultipleObjectsEx(
    DWORD aCount, const HANDLE* aHandles, DWORD aMilliseconds, DWORD aWakeMask,
    DWORD aFlags);
extern "C" DWORD WINAPI GeckoW10mStoreGetSysColor(int aIndex);
extern "C" UINT WINAPI GeckoW10mStoreGetCaretBlinkTime();

// The name is only ever stringified or pasted, never passed on, so a Windows
// header that defines it as a macro cannot rename it.
#define W10M_BIND(name, impl)                                             \
  extern "C" decltype(impl) w10m_fn_##name __asm__(#name);                \
  extern "C" decltype(impl) w10m_fn_##name __attribute__((alias(#impl))); \
  extern "C" const void* const w10m_imp_##name __asm__("__imp_" #name) =  \
      reinterpret_cast<const void*>(&impl)

#define W10M_LOG_ONCE(dll, name)                   \
  static volatile LONG w10m_logged = 0;            \
  if (!::InterlockedExchange(&w10m_logged, 1)) {   \
    GeckoW10mRecordStub(dll, name);                \
  }

// Not on the device: what the delay-load hook answered, logged as it logged.
#define W10M_ABSENT(name, dll, type, value)   \
  extern "C" type w10m_s_##name() {           \
    W10M_LOG_ONCE(dll, #name)                 \
    return (type)(value);                     \
  }                                           \
  W10M_BIND(name, w10m_s_##name)

// On the device, but not this port's to call.
#define W10M_FAIL(name, dll, type, value)                 \
  extern "C" type w10m_s_##name() {                       \
    W10M_LOG_ONCE("store", #name)                         \
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);           \
    return (type)(value);                                 \
  }                                                       \
  W10M_BIND(name, w10m_s_##name)

namespace {

struct CountedString {
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
};

}  // namespace

extern "C" {

// ---- Not on the device, with answers better than zero ---------------------

DWORD WINAPI w10m_MsgWaitForMultipleObjectsEx(DWORD aCount,
                                              const HANDLE* aHandles,
                                              DWORD aMilliseconds,
                                              DWORD aWakeMask, DWORD aFlags) {
  W10M_LOG_ONCE("user32.dll", "MsgWaitForMultipleObjectsEx")
  return GeckoW10mStoreMsgWaitForMultipleObjectsEx(aCount, aHandles,
                                                   aMilliseconds, aWakeMask,
                                                   aFlags);
}

DWORD WINAPI w10m_GetSysColor(int aIndex) {
  W10M_LOG_ONCE("user32.dll", "GetSysColor")
  return GeckoW10mStoreGetSysColor(aIndex);
}

UINT WINAPI w10m_GetCaretBlinkTime() {
  W10M_LOG_ONCE("user32.dll", "GetCaretBlinkTime")
  return GeckoW10mStoreGetCaretBlinkTime();
}

// ---- Thread priority for audio, on the plain scheduler ---------------------
//
// MMCSS lifts an audio thread above the rest so playback does not starve
// under load; cubeb's WASAPI thread and WebRTC's ask for it. An app may not,
// but it may raise its own thread to the top of its class, which is the part
// that matters. The handle remembers the priority to go back to.

constexpr INT_PTR kAvrtHandleBias = 0x100;

HANDLE WINAPI w10m_AvSetMmThreadCharacteristicsA(LPCSTR aTaskName,
                                                 LPDWORD aTaskIndex) {
  const HANDLE thread = ::GetCurrentThread();
  const int previous = ::GetThreadPriority(thread);
  if (!aTaskName || previous == THREAD_PRIORITY_ERROR_RETURN ||
      !::SetThreadPriority(thread, THREAD_PRIORITY_TIME_CRITICAL)) {
    return nullptr;
  }
  if (aTaskIndex && !*aTaskIndex) {
    *aTaskIndex = 1;
  }
  return reinterpret_cast<HANDLE>(static_cast<INT_PTR>(previous) +
                                  kAvrtHandleBias);
}

BOOL WINAPI w10m_AvRevertMmThreadCharacteristics(HANDLE aHandle) {
  if (!aHandle) {
    ::SetLastError(ERROR_INVALID_HANDLE);
    return FALSE;
  }
  const int previous =
      static_cast<int>(reinterpret_cast<INT_PTR>(aHandle) - kAvrtHandleBias);
  return ::SetThreadPriority(::GetCurrentThread(), previous);
}

// ---- Randomness: the system RNG, through the allowed bcrypt entry ---------

BOOL WINAPI w10m_ProcessPrng(PBYTE aData, SIZE_T aLength) {
  while (aLength) {
    const ULONG chunk =
        aLength > 0x10000000 ? 0x10000000 : static_cast<ULONG>(aLength);
    if (!BCRYPT_SUCCESS(::BCryptGenRandom(nullptr, aData, chunk,
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
      // ProcessPrng is documented never to fail, and Rust's std aborts if it
      // does; the system RNG failing is not a state to carry on in.
      __fastfail(FAST_FAIL_FATAL_APP_EXIT);
    }
    aData += chunk;
    aLength -= chunk;
  }
  return TRUE;
}

// ---- ntdll helpers, on allowed names -------------------------------------

ULONGLONG NTAPI w10m_VerSetConditionMask(ULONGLONG aMask, DWORD aTypeMask,
                                         BYTE aCondition) {
  aCondition &= 0x07;
  if (!aTypeMask || !aCondition) {
    return aMask;
  }
  int shift;
  if (aTypeMask & VER_PRODUCT_TYPE) {
    shift = 21;
  } else if (aTypeMask & VER_SUITENAME) {
    shift = 18;
  } else if (aTypeMask & VER_SERVICEPACKMAJOR) {
    shift = 15;
  } else if (aTypeMask & VER_SERVICEPACKMINOR) {
    shift = 12;
  } else if (aTypeMask & VER_PLATFORMID) {
    shift = 9;
  } else if (aTypeMask & VER_BUILDNUMBER) {
    shift = 6;
  } else if (aTypeMask & VER_MAJORVERSION) {
    shift = 3;
  } else if (aTypeMask & VER_MINORVERSION) {
    shift = 0;
  } else {
    return aMask;
  }
  return aMask | (static_cast<ULONGLONG>(aCondition) << shift);
}

BOOLEAN NTAPI w10m_RtlFreeHeap(PVOID aHeap, ULONG aFlags, PVOID aMem) {
  return ::HeapFree(aHeap, aFlags, aMem) ? TRUE : FALSE;
}

VOID NTAPI w10m_RtlInitUnicodeString(CountedString* aDest, PCWSTR aSource) {
  if (!aDest) {
    return;
  }
  aDest->Buffer = const_cast<PWSTR>(aSource);
  if (!aSource) {
    aDest->Length = aDest->MaximumLength = 0;
    return;
  }
  size_t bytes = wcslen(aSource) * sizeof(WCHAR);
  if (bytes > 0xFFFC) {
    bytes = 0xFFFC;
  }
  aDest->Length = static_cast<USHORT>(bytes);
  aDest->MaximumLength = static_cast<USHORT>(bytes + sizeof(WCHAR));
}

// ntdll's own strings come from the process heap as well.
VOID NTAPI w10m_RtlFreeUnicodeString(CountedString* aString) {
  if (aString && aString->Buffer) {
    ::HeapFree(::GetProcessHeap(), 0, aString->Buffer);
    aString->Buffer = nullptr;
    aString->Length = aString->MaximumLength = 0;
  }
}

// The statuses xul's callers see, chiefly Rust's file system code, which
// reads the NT calls' results through this; and the NTSTATUS form of a Win32
// error. Anything else maps to what ntdll answers for a status it has no
// translation for.
ULONG NTAPI w10m_RtlNtStatusToDosError(LONG aStatus) {
  switch (static_cast<ULONG>(aStatus)) {
    case 0x00000000: return ERROR_SUCCESS;
    case 0x00000102: return WAIT_TIMEOUT;                // TIMEOUT
    case 0x00000103: return ERROR_IO_PENDING;            // PENDING
    case 0x80000005: return ERROR_MORE_DATA;             // BUFFER_OVERFLOW
    case 0x80000006: return ERROR_NO_MORE_FILES;         // NO_MORE_FILES
    case 0x8000001A: return ERROR_NO_MORE_ITEMS;         // NO_MORE_ENTRIES
    case 0xC0000001: return ERROR_GEN_FAILURE;           // UNSUCCESSFUL
    case 0xC0000002: return ERROR_INVALID_FUNCTION;      // NOT_IMPLEMENTED
    case 0xC0000003: return ERROR_INVALID_PARAMETER;     // INVALID_INFO_CLASS
    case 0xC0000004: return ERROR_BAD_LENGTH;            // INFO_LENGTH_MISMATCH
    case 0xC0000005: return ERROR_NOACCESS;              // ACCESS_VIOLATION
    case 0xC0000008: return ERROR_INVALID_HANDLE;
    case 0xC000000D: return ERROR_INVALID_PARAMETER;
    case 0xC000000F: return ERROR_FILE_NOT_FOUND;        // NO_SUCH_FILE
    case 0xC0000010: return ERROR_INVALID_FUNCTION;      // INVALID_DEVICE_REQUEST
    case 0xC0000011: return ERROR_HANDLE_EOF;            // END_OF_FILE
    case 0xC0000017: return ERROR_NOT_ENOUGH_MEMORY;     // NO_MEMORY
    case 0xC0000022: return ERROR_ACCESS_DENIED;
    case 0xC0000023: return ERROR_INSUFFICIENT_BUFFER;   // BUFFER_TOO_SMALL
    case 0xC0000033: return ERROR_INVALID_NAME;          // OBJECT_NAME_INVALID
    case 0xC0000034: return ERROR_FILE_NOT_FOUND;        // OBJECT_NAME_NOT_FOUND
    case 0xC0000035: return ERROR_ALREADY_EXISTS;        // OBJECT_NAME_COLLISION
    case 0xC0000039: return ERROR_BAD_PATHNAME;          // OBJECT_PATH_INVALID
    case 0xC000003A: return ERROR_PATH_NOT_FOUND;        // OBJECT_PATH_NOT_FOUND
    case 0xC000003B: return ERROR_BAD_PATHNAME;          // OBJECT_PATH_SYNTAX_BAD
    case 0xC0000043: return ERROR_SHARING_VIOLATION;
    case 0xC0000054: return ERROR_LOCK_VIOLATION;        // FILE_LOCK_CONFLICT
    case 0xC0000056: return ERROR_ACCESS_DENIED;         // DELETE_PENDING
    case 0xC000007F: return ERROR_DISK_FULL;
    case 0xC00000BA: return ERROR_ACCESS_DENIED;         // FILE_IS_A_DIRECTORY
    case 0xC00000BB: return ERROR_NOT_SUPPORTED;
    case 0xC0000101: return ERROR_DIR_NOT_EMPTY;         // DIRECTORY_NOT_EMPTY
    case 0xC0000103: return ERROR_DIRECTORY;             // NOT_A_DIRECTORY
    case 0xC0000106: return ERROR_FILENAME_EXCED_RANGE;  // NAME_TOO_LONG
    case 0xC0000120: return ERROR_OPERATION_ABORTED;     // CANCELLED
    case 0xC0000121: return ERROR_ACCESS_DENIED;         // CANNOT_DELETE
    case 0xC000014B: return ERROR_BROKEN_PIPE;           // PIPE_BROKEN
    case 0xC00000B0: return ERROR_PIPE_NOT_CONNECTED;    // PIPE_DISCONNECTED
    case 0xC00000B1: return ERROR_NO_DATA;               // PIPE_CLOSING
  }
  if ((static_cast<ULONG>(aStatus) & 0xFFFF0000) == 0xC0070000) {
    return static_cast<ULONG>(aStatus) & 0xFFFF;  // FACILITY_NTWIN32
  }
  return ERROR_MR_MID_NOT_FOUND;
}

// ---- Rectangle arithmetic: user32's, and nothing but arithmetic ----------

BOOL WINAPI w10m_SetRect(LPRECT aRect, int aLeft, int aTop, int aRight,
                         int aBottom) {
  if (!aRect) return FALSE;
  aRect->left = aLeft;
  aRect->top = aTop;
  aRect->right = aRight;
  aRect->bottom = aBottom;
  return TRUE;
}

BOOL WINAPI w10m_SetRectEmpty(LPRECT aRect) {
  return w10m_SetRect(aRect, 0, 0, 0, 0);
}

BOOL WINAPI w10m_IsRectEmpty(const RECT* aRect) {
  return !aRect || aRect->left >= aRect->right || aRect->top >= aRect->bottom;
}

BOOL WINAPI w10m_EqualRect(const RECT* aA, const RECT* aB) {
  if (!aA || !aB) return FALSE;
  return aA->left == aB->left && aA->top == aB->top &&
         aA->right == aB->right && aA->bottom == aB->bottom;
}

BOOL WINAPI w10m_InflateRect(LPRECT aRect, int aDx, int aDy) {
  if (!aRect) return FALSE;
  aRect->left -= aDx;
  aRect->top -= aDy;
  aRect->right += aDx;
  aRect->bottom += aDy;
  return TRUE;
}

BOOL WINAPI w10m_OffsetRect(LPRECT aRect, int aDx, int aDy) {
  if (!aRect) return FALSE;
  aRect->left += aDx;
  aRect->top += aDy;
  aRect->right += aDx;
  aRect->bottom += aDy;
  return TRUE;
}

BOOL WINAPI w10m_IntersectRect(LPRECT aDest, const RECT* aA, const RECT* aB) {
  if (!aDest || !aA || !aB) return FALSE;
  if (w10m_IsRectEmpty(aA) || w10m_IsRectEmpty(aB) ||
      aA->left >= aB->right || aB->left >= aA->right ||
      aA->top >= aB->bottom || aB->top >= aA->bottom) {
    w10m_SetRectEmpty(aDest);
    return FALSE;
  }
  aDest->left = aA->left > aB->left ? aA->left : aB->left;
  aDest->top = aA->top > aB->top ? aA->top : aB->top;
  aDest->right = aA->right < aB->right ? aA->right : aB->right;
  aDest->bottom = aA->bottom < aB->bottom ? aA->bottom : aB->bottom;
  return TRUE;
}

BOOL WINAPI w10m_PtInRect(const RECT* aRect, POINT aPoint) {
  if (!aRect) return FALSE;
  return aPoint.x >= aRect->left && aPoint.x < aRect->right &&
         aPoint.y >= aRect->top && aPoint.y < aRect->bottom;
}

// ---- shlwapi's path helpers, on PathCch, which an app may use ------------

LPWSTR WINAPI w10m_PathFindFileNameW(LPCWSTR aPath) {
  if (!aPath) return nullptr;
  LPCWSTR leaf = aPath;
  for (LPCWSTR c = aPath; *c; ++c) {
    if ((*c == L'\\' || *c == L'/' || *c == L':') && c[1] && c[1] != L'\\' &&
        c[1] != L'/') {
      leaf = c + 1;
    }
  }
  return const_cast<LPWSTR>(leaf);
}

BOOL WINAPI w10m_PathRemoveFileSpecW(LPWSTR aPath) {
  if (!aPath) return FALSE;
  return ::PathCchRemoveFileSpec(aPath, wcslen(aPath) + 1) == S_OK;
}

LPWSTR WINAPI w10m_PathCombineW(LPWSTR aDest, LPCWSTR aDir, LPCWSTR aFile) {
  if (!aDest) return nullptr;
  if ((!aDir && !aFile) ||
      FAILED(::PathCchCombineEx(aDest, MAX_PATH, aDir, aFile,
                                PATHCCH_NONE))) {
    aDest[0] = L'\0';
    return nullptr;
  }
  return aDest;
}

// PathAppend treats a leading backslash on the part appended as relative,
// where PathCchCombine would take it as the root.
BOOL WINAPI w10m_PathAppendW(LPWSTR aPath, LPCWSTR aMore) {
  if (!aPath || !aMore) return FALSE;
  if (!(aMore[0] == L'\\' && aMore[1] == L'\\')) {
    while (*aMore == L'\\') ++aMore;
  }
  WCHAR base[MAX_PATH];
  const size_t length = wcslen(aPath);
  if (length >= MAX_PATH) return FALSE;
  memcpy(base, aPath, (length + 1) * sizeof(WCHAR));
  return SUCCEEDED(
      ::PathCchCombineEx(aPath, MAX_PATH, base, aMore, PATHCCH_NONE));
}

BOOL WINAPI w10m_PathCanonicalizeW(LPWSTR aDest, LPCWSTR aSource) {
  if (!aDest || !aSource) {
    ::SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }
  if (FAILED(::PathCchCanonicalizeEx(aDest, MAX_PATH, aSource,
                                     PATHCCH_NONE))) {
    aDest[0] = L'\0';
    return FALSE;
  }
  return TRUE;
}

LPWSTR WINAPI w10m_StrStrIW(LPCWSTR aHaystack, LPCWSTR aNeedle) {
  if (!aHaystack || !aNeedle || !*aNeedle) return nullptr;
  const int needle = static_cast<int>(wcslen(aNeedle));
  int remaining = static_cast<int>(wcslen(aHaystack));
  for (LPCWSTR at = aHaystack; remaining >= needle; ++at, --remaining) {
    if (::CompareStringOrdinal(at, needle, aNeedle, needle, TRUE) ==
        CSTR_EQUAL) {
      return const_cast<LPWSTR>(at);
    }
  }
  return nullptr;
}

}  // extern "C"

// ---- WinRT in place of the desktop's notifications and power requests ----
//
// The threads that ask for these are Gecko's own, with no apartment of their
// own; the process's implicit multithreaded apartment is enough for the
// activation factories, and is entered once and never left.

namespace {

bool EnsureWinRT() {
  static const bool sReady = [] {
    CO_MTA_USAGE_COOKIE cookie;
    return SUCCEEDED(::CoIncrementMTAUsage(&cookie));
  }();
  return sReady;
}

template <size_t N>
HRESULT GetStatics(const wchar_t (&aClass)[N], REFIID aIid, void** aOut) {
  HSTRING_HEADER header;
  HSTRING name;
  HRESULT hr = ::WindowsCreateStringReference(
      aClass, static_cast<UINT32>(N - 1), &header, &name);
  if (SUCCEEDED(hr)) {
    hr = ::RoGetActivationFactory(name, aIid, aOut);
  }
  return hr;
}

using ABI::Windows::Networking::Connectivity::INetworkInformationStatics;
using ABI::Windows::Networking::Connectivity::INetworkStatusChangedEventHandler;

// netioapi.h's PIPINTERFACE_CHANGE_CALLBACK and MIB_NOTIFICATION_TYPE.
typedef VOID(NTAPI* InterfaceChangeCallback)(PVOID aContext, PVOID aRow,
                                              int aType);
constexpr int kMibParameterNotification = 0;
constexpr int kMibInitialNotification = 3;

// NetworkStatusChanged fires for what NotifyIpInterfaceChange reports -- an
// interface coming, going or changing its addresses -- though without saying
// which interface; the row is left null, which the callers here never read.
// Cancelling waits for a callback in flight, as CancelMibChangeNotify2 does.
class InterfaceChangeSubscription final
    : public INetworkStatusChangedEventHandler,
      public IAgileObject {
 public:
  InterfaceChangeSubscription(InterfaceChangeCallback aCallback,
                              PVOID aContext)
      : mCallback(aCallback), mContext(aContext) {}

  IFACEMETHODIMP QueryInterface(REFIID aIid, void** aOut) override {
    if (!aOut) {
      return E_POINTER;
    }
    if (aIid == __uuidof(IUnknown) ||
        aIid == __uuidof(INetworkStatusChangedEventHandler)) {
      *aOut = static_cast<INetworkStatusChangedEventHandler*>(this);
    } else if (aIid == __uuidof(IAgileObject)) {
      *aOut = static_cast<IAgileObject*>(this);
    } else {
      *aOut = nullptr;
      return E_NOINTERFACE;
    }
    AddRef();
    return S_OK;
  }
  IFACEMETHODIMP_(ULONG) AddRef() override {
    return static_cast<ULONG>(::InterlockedIncrement(&mRefCount));
  }
  IFACEMETHODIMP_(ULONG) Release() override {
    const LONG count = ::InterlockedDecrement(&mRefCount);
    if (!count) {
      if (mStatics) {
        mStatics->Release();
      }
      delete this;
    }
    return static_cast<ULONG>(count);
  }
  IFACEMETHODIMP Invoke(IInspectable*) override {
    Notify(kMibParameterNotification);
    return S_OK;
  }

  void Notify(int aType) {
    ::AcquireSRWLockShared(&mLock);
    if (mCallback) {
      mCallback(mContext, nullptr, aType);
    }
    ::ReleaseSRWLockShared(&mLock);
  }

  bool Subscribe() {
    if (FAILED(GetStatics(
            RuntimeClass_Windows_Networking_Connectivity_NetworkInformation,
            __uuidof(INetworkInformationStatics),
            reinterpret_cast<void**>(&mStatics)))) {
      mStatics = nullptr;
      return false;
    }
    return SUCCEEDED(mStatics->add_NetworkStatusChanged(this, &mToken));
  }

  void Revoke() {
    mStatics->remove_NetworkStatusChanged(mToken);
    ::AcquireSRWLockExclusive(&mLock);
    mCallback = nullptr;
    ::ReleaseSRWLockExclusive(&mLock);
  }

 private:
  ~InterfaceChangeSubscription() = default;

  volatile LONG mRefCount = 1;
  SRWLOCK mLock = SRWLOCK_INIT;
  InterfaceChangeCallback mCallback;
  PVOID mContext;
  INetworkInformationStatics* mStatics = nullptr;
  EventRegistrationToken mToken = {};
};

VOID CALLBACK DeliverInitialNotification(PTP_CALLBACK_INSTANCE,
                                         PVOID aSubscription) {
  auto* subscription = static_cast<InterfaceChangeSubscription*>(aSubscription);
  subscription->Notify(kMibInitialNotification);
  subscription->Release();
}

// A power request is a DisplayRequest. Keeping the screen on is the one kind
// an app can ask for; the system and execution kinds ask that the machine not
// sleep under a running process, and a foreground app on the phone is not
// suspended, so those succeed with nothing to do.
struct PowerRequest {
  ABI::Windows::System::Display::IDisplayRequest* mDisplay;
  LONG mDisplayActive;
};

constexpr int kPowerRequestDisplayRequired = 0;

PowerRequest* AsPowerRequest(HANDLE aHandle) {
  if (!aHandle || aHandle == INVALID_HANDLE_VALUE) {
    ::SetLastError(ERROR_INVALID_HANDLE);
    return nullptr;
  }
  return static_cast<PowerRequest*>(aHandle);
}

// winternl.h's IO_STATUS_BLOCK and OBJECT_ATTRIBUTES, which this file cannot
// include beside windows.h.
struct IoStatusBlock {
  union {
    LONG Status;
    PVOID Pointer;
  };
  ULONG_PTR Information;
};

struct ObjectAttributes {
  ULONG Length;
  HANDLE RootDirectory;
  CountedString* ObjectName;
  ULONG Attributes;
  PVOID SecurityDescriptor;
  PVOID SecurityQualityOfService;
};

constexpr LONG kStatusSuccess = 0;
constexpr LONG kStatusInvalidParameter = static_cast<LONG>(0xC000000DL);
constexpr LONG kStatusEndOfFile = static_cast<LONG>(0xC0000011L);
constexpr LONG kStatusNoMemory = static_cast<LONG>(0xC0000017L);
constexpr LONG kStatusObjectNameNotFound = static_cast<LONG>(0xC0000034L);
constexpr LONG kStatusObjectPathNotFound = static_cast<LONG>(0xC000003AL);
constexpr LONG kStatusObjectPathSyntaxBad = static_cast<LONG>(0xC000003BL);
constexpr LONG kStatusFileIsADirectory = static_cast<LONG>(0xC00000BAL);
constexpr LONG kStatusNotADirectory = static_cast<LONG>(0xC0000103L);

constexpr ULONG kObjDontReparse = 0x00001000;
constexpr ULONG kFileDirectoryFile = 0x00000001;
constexpr ULONG kFileSynchronousIoAlert = 0x00000010;
constexpr ULONG kFileSynchronousIoNonalert = 0x00000020;
constexpr ULONG kFileNonDirectoryFile = 0x00000040;
constexpr ULONG kFileDeleteOnClose = 0x00001000;
constexpr ULONG kFileOpenReparsePoint = 0x00200000;
constexpr ULONG_PTR kFileOpened = 1;

// A Win32 error in NTSTATUS form, which RtlNtStatusToDosError above gives
// back unchanged; the few statuses callers test for by value are named.
LONG StatusFromError(DWORD aError) {
  switch (aError) {
    case ERROR_FILE_NOT_FOUND: return kStatusObjectNameNotFound;
    case ERROR_PATH_NOT_FOUND: return kStatusObjectPathNotFound;
    case ERROR_HANDLE_EOF: return kStatusEndOfFile;
  }
  return static_cast<LONG>(0xC0070000UL | (aError & 0xFFFF));
}

LONG Complete(IoStatusBlock* aIo, HANDLE aEvent, LONG aStatus,
              ULONG_PTR aInformation) {
  if (aIo) {
    aIo->Status = aStatus;
    aIo->Information = aInformation;
  }
  if (aEvent) {
    ::SetEvent(aEvent);
  }
  return aStatus;
}

// NtReadFile and NtWriteFile, as Rust's standard library calls them: on a
// synchronous handle, at the current position or at an offset, with no APC.
// The Win32 calls take the same handle; an offset goes in an OVERLAPPED,
// which on an asynchronous handle is then waited for, as the NT caller would.
template <typename Transfer>
LONG TransferAt(HANDLE aFile, HANDLE aEvent, IoStatusBlock* aIo,
                const LARGE_INTEGER* aOffset, bool aAllowAppend,
                Transfer aTransfer) {
  if (aEvent) {
    ::ResetEvent(aEvent);
  }
  DWORD done = 0;
  BOOL ok;
  // -2 is FILE_USE_FILE_POINTER_POSITION; -1, on a write, the end of file,
  // which WriteFile spells the same way.
  if (aOffset && (aOffset->QuadPart >= 0 ||
                  (aAllowAppend && aOffset->QuadPart == -1))) {
    OVERLAPPED overlapped = {};
    overlapped.Offset = aOffset->LowPart;
    overlapped.OffsetHigh = static_cast<DWORD>(aOffset->HighPart);
    ok = aTransfer(&done, &overlapped);
    if (!ok && ::GetLastError() == ERROR_IO_PENDING) {
      ok = ::GetOverlappedResult(aFile, &overlapped, &done, TRUE);
    }
  } else {
    ok = aTransfer(&done, nullptr);
  }
  if (!ok) {
    return Complete(aIo, aEvent, StatusFromError(::GetLastError()), 0);
  }
  return Complete(aIo, aEvent, kStatusSuccess, done);
}

}  // namespace

extern "C" {

// ---- COM ----

HRESULT WINAPI w10m_CoInitialize(LPVOID aReserved) {
  return ::CoInitializeEx(aReserved, COINIT_APARTMENTTHREADED);
}

// ---- Network change notification ----

DWORD WINAPI w10m_NotifyIpInterfaceChange(ULONG aFamily,
                                          InterfaceChangeCallback aCallback,
                                          PVOID aContext,
                                          BOOLEAN aInitialNotification,
                                          HANDLE* aHandle) {
  if (!aCallback || !aHandle) {
    return ERROR_INVALID_PARAMETER;
  }
  *aHandle = nullptr;
  if (!EnsureWinRT()) {
    return ERROR_NOT_SUPPORTED;
  }
  auto* subscription = new (std::nothrow)
      InterfaceChangeSubscription(aCallback, aContext);
  if (!subscription) {
    return ERROR_NOT_ENOUGH_MEMORY;
  }
  if (!subscription->Subscribe()) {
    subscription->Release();
    return ERROR_NOT_SUPPORTED;
  }
  if (aInitialNotification) {
    subscription->AddRef();
    if (!::TrySubmitThreadpoolCallback(DeliverInitialNotification,
                                       subscription, nullptr)) {
      subscription->Release();
    }
  }
  *aHandle = static_cast<INetworkStatusChangedEventHandler*>(subscription);
  return NO_ERROR;
}

DWORD WINAPI w10m_CancelMibChangeNotify2(HANDLE aHandle) {
  if (!aHandle) {
    return ERROR_INVALID_HANDLE;
  }
  auto* subscription = static_cast<InterfaceChangeSubscription*>(
      static_cast<INetworkStatusChangedEventHandler*>(aHandle));
  subscription->Revoke();
  subscription->Release();
  return NO_ERROR;
}

// ---- Power requests ----

HANDLE WINAPI w10m_PowerCreateRequest(PVOID aReason) {
  if (!EnsureWinRT()) {
    ::SetLastError(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
  }
  HSTRING_HEADER header;
  HSTRING name;
  IInspectable* instance = nullptr;
  HRESULT hr = ::WindowsCreateStringReference(
      RuntimeClass_Windows_System_Display_DisplayRequest,
      static_cast<UINT32>(
          wcslen(RuntimeClass_Windows_System_Display_DisplayRequest)),
      &header, &name);
  if (SUCCEEDED(hr)) {
    hr = ::RoActivateInstance(name, &instance);
  }
  ABI::Windows::System::Display::IDisplayRequest* display = nullptr;
  if (SUCCEEDED(hr)) {
    hr = instance->QueryInterface(
        __uuidof(ABI::Windows::System::Display::IDisplayRequest),
        reinterpret_cast<void**>(&display));
    instance->Release();
  }
  if (FAILED(hr)) {
    ::SetLastError(static_cast<DWORD>(hr));
    return INVALID_HANDLE_VALUE;
  }
  auto* request = new (std::nothrow) PowerRequest{display, 0};
  if (!request) {
    display->Release();
    ::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return INVALID_HANDLE_VALUE;
  }
  return request;
}

BOOL WINAPI w10m_PowerSetRequest(HANDLE aHandle, int aType) {
  PowerRequest* request = AsPowerRequest(aHandle);
  if (!request) {
    return FALSE;
  }
  if (aType != kPowerRequestDisplayRequired) {
    return TRUE;
  }
  const HRESULT hr = request->mDisplay->RequestActive();
  if (FAILED(hr)) {
    ::SetLastError(static_cast<DWORD>(hr));
    return FALSE;
  }
  ++request->mDisplayActive;
  return TRUE;
}

// Gecko forgets a request once it has cleared it, never closing it, so the
// last clear frees it.
BOOL WINAPI w10m_PowerClearRequest(HANDLE aHandle, int aType) {
  PowerRequest* request = AsPowerRequest(aHandle);
  if (!request) {
    return FALSE;
  }
  if (aType == kPowerRequestDisplayRequired && request->mDisplayActive) {
    const HRESULT hr = request->mDisplay->RequestRelease();
    if (FAILED(hr)) {
      ::SetLastError(static_cast<DWORD>(hr));
      return FALSE;
    }
    --request->mDisplayActive;
  }
  if (!request->mDisplayActive) {
    request->mDisplay->Release();
    delete request;
  }
  return TRUE;
}

// ---- NT file calls, on the Win32 ones ----

LONG NTAPI w10m_NtReadFile(HANDLE aFile, HANDLE aEvent, PVOID aApcRoutine,
                           PVOID aApcContext, IoStatusBlock* aIo,
                           PVOID aBuffer, ULONG aLength,
                           const LARGE_INTEGER* aOffset, const ULONG* aKey) {
  return TransferAt(aFile, aEvent, aIo, aOffset, false,
                    [&](DWORD* aDone, OVERLAPPED* aOverlapped) {
                      return ::ReadFile(aFile, aBuffer, aLength, aDone,
                                        aOverlapped);
                    });
}

LONG NTAPI w10m_NtWriteFile(HANDLE aFile, HANDLE aEvent, PVOID aApcRoutine,
                            PVOID aApcContext, IoStatusBlock* aIo,
                            const void* aBuffer, ULONG aLength,
                            const LARGE_INTEGER* aOffset, const ULONG* aKey) {
  return TransferAt(aFile, aEvent, aIo, aOffset, true,
                    [&](DWORD* aDone, OVERLAPPED* aOverlapped) {
                      return ::WriteFile(aFile, aBuffer, aLength, aDone,
                                         aOverlapped);
                    });
}

// NtOpenFile, for a DOS path in NT form or a name relative to an open
// directory -- how Rust's remove_dir_all walks a tree. OBJ_DONT_REPARSE has
// no Win32 spelling and is refused as older Windows refuses it, after which
// that caller opens with FILE_OPEN_REPARSE_POINT alone, which CreateFile2
// does honour.
LONG NTAPI w10m_NtOpenFile(HANDLE* aHandle, ACCESS_MASK aAccess,
                           const ObjectAttributes* aAttributes,
                           IoStatusBlock* aIo, ULONG aShare, ULONG aOptions) {
  if (!aHandle || !aAttributes || !aAttributes->ObjectName ||
      (aAttributes->Attributes & kObjDontReparse)) {
    return Complete(aIo, nullptr, kStatusInvalidParameter, 0);
  }
  *aHandle = nullptr;
  const CountedString* objectName = aAttributes->ObjectName;
  const size_t nameLength = objectName->Length / sizeof(WCHAR);
  const WCHAR* nameChars = objectName->Buffer;

  size_t rootLength = 0;
  if (aAttributes->RootDirectory) {
    rootLength = ::GetFinalPathNameByHandleW(aAttributes->RootDirectory,
                                             nullptr, 0, FILE_NAME_NORMALIZED);
    if (!rootLength) {
      return Complete(aIo, nullptr, StatusFromError(::GetLastError()), 0);
    }
  } else {
    // \??\C:\... is the NT spelling of \\?\C:\...
    if (nameLength < 4 || wcsncmp(nameChars, L"\\??\\", 4) != 0) {
      return Complete(aIo, nullptr, kStatusObjectPathSyntaxBad, 0);
    }
  }

  WCHAR* path = static_cast<WCHAR*>(::HeapAlloc(
      ::GetProcessHeap(), 0, (rootLength + nameLength + 2) * sizeof(WCHAR)));
  if (!path) {
    return Complete(aIo, nullptr, kStatusNoMemory, 0);
  }
  size_t at = 0;
  if (aAttributes->RootDirectory) {
    const DWORD written = ::GetFinalPathNameByHandleW(
        aAttributes->RootDirectory, path, static_cast<DWORD>(rootLength),
        FILE_NAME_NORMALIZED);
    if (!written || written >= rootLength) {
      const DWORD error = written ? ERROR_INSUFFICIENT_BUFFER : ::GetLastError();
      ::HeapFree(::GetProcessHeap(), 0, path);
      return Complete(aIo, nullptr, StatusFromError(error), 0);
    }
    at = written;
    if (nameLength && path[at - 1] != L'\\') {
      path[at++] = L'\\';
    }
    memcpy(path + at, nameChars, nameLength * sizeof(WCHAR));
    at += nameLength;
  } else {
    memcpy(path, L"\\\\?\\", 4 * sizeof(WCHAR));
    memcpy(path + 4, nameChars + 4, (nameLength - 4) * sizeof(WCHAR));
    at = nameLength;
  }
  path[at] = L'\0';

  CREATEFILE2_EXTENDED_PARAMETERS parameters = {};
  parameters.dwSize = sizeof(parameters);
  parameters.dwFileFlags = FILE_FLAG_BACKUP_SEMANTICS;
  if (aOptions & kFileOpenReparsePoint) {
    parameters.dwFileFlags |= FILE_FLAG_OPEN_REPARSE_POINT;
  }
  if (aOptions & kFileDeleteOnClose) {
    parameters.dwFileFlags |= FILE_FLAG_DELETE_ON_CLOSE;
  }
  if (!(aOptions & (kFileSynchronousIoAlert | kFileSynchronousIoNonalert))) {
    parameters.dwFileFlags |= FILE_FLAG_OVERLAPPED;
  }
  const HANDLE file =
      ::CreateFile2(path, aAccess, aShare, OPEN_EXISTING, &parameters);
  const DWORD openError = ::GetLastError();
  ::HeapFree(::GetProcessHeap(), 0, path);
  if (file == INVALID_HANDLE_VALUE) {
    return Complete(aIo, nullptr, StatusFromError(openError), 0);
  }

  if (aOptions & (kFileDirectoryFile | kFileNonDirectoryFile)) {
    FILE_BASIC_INFO basic = {};
    LONG mismatch = kStatusSuccess;
    if (!::GetFileInformationByHandleEx(file, FileBasicInfo, &basic,
                                        sizeof(basic))) {
      mismatch = StatusFromError(::GetLastError());
    } else {
      const bool isDirectory = basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY;
      if ((aOptions & kFileDirectoryFile) && !isDirectory) {
        mismatch = kStatusNotADirectory;
      } else if ((aOptions & kFileNonDirectoryFile) && isDirectory) {
        mismatch = kStatusFileIsADirectory;
      }
    }
    if (mismatch != kStatusSuccess) {
      ::CloseHandle(file);
      return Complete(aIo, nullptr, mismatch, 0);
    }
  }

  *aHandle = file;
  return Complete(aIo, nullptr, kStatusSuccess, kFileOpened);
}

// ---- The screen's device context, from what the shell knows of the screen --
//
// The engine is headless: no window it opens is ever drawn by GDI, and every
// other GDI call is already answered without a device context. What it still
// asks a DC for is the screen itself -- its density above all, which
// WinUtils::SystemDPI turns into the scale of everything. The shell reads
// DisplayInformation on the UI thread and leaves the logical DPI in
// GECKO_W10M_LOGICAL_DPI (MainPage.cpp); the size is GetSystemMetrics', on
// the sysparams API set. Any other DC -- a printer's, a memory DC -- was never
// created here, and answers as an invalid handle does.

#define W10M_SCREEN_DC (reinterpret_cast<HDC>(static_cast<UINT_PTR>(0x5743)))

static int w10m_ScreenDpi() {
  static volatile LONG cached = 0;
  LONG dpi = cached;
  if (!dpi) {
    wchar_t text[16] = {};
    const DWORD n = ::GetEnvironmentVariableW(L"GECKO_W10M_LOGICAL_DPI", text,
                                              ARRAYSIZE(text));
    dpi = (n > 0 && n < ARRAYSIZE(text)) ? wcstol(text, nullptr, 10) : 0;
    if (dpi <= 0 || dpi > 2000) {
      dpi = USER_DEFAULT_SCREEN_DPI;
    }
    ::InterlockedExchange(&cached, dpi);
  }
  return dpi;
}

HDC WINAPI w10m_GetDC(HWND aWindow) { return W10M_SCREEN_DC; }

int WINAPI w10m_ReleaseDC(HWND aWindow, HDC aDC) {
  return aDC == W10M_SCREEN_DC ? 1 : 0;
}

int WINAPI w10m_GetDeviceCaps(HDC aDC, int aIndex) {
  if (aDC != W10M_SCREEN_DC) {
    ::SetLastError(ERROR_INVALID_HANDLE);
    return 0;
  }
  switch (aIndex) {
    case LOGPIXELSX:
    case LOGPIXELSY:
      return w10m_ScreenDpi();
    case TECHNOLOGY:
      return DT_RASDISPLAY;
    case BITSPIXEL:
      return 32;
    case PLANES:
      return 1;
    case NUMCOLORS:
      return -1;
    case HORZRES:
    case DESKTOPHORZRES:
      return ::GetSystemMetrics(SM_CXSCREEN);
    case VERTRES:
    case DESKTOPVERTRES:
      return ::GetSystemMetrics(SM_CYSCREEN);
    case VREFRESH:
      return 60;
    default:
      return 0;
  }
}

// A phone's panel has no colour profile; both phones answered "none" when
// asked the desktop way, and gfxWindowsPlatform then uses sRGB.
BOOL WINAPI w10m_GetICMProfileW(HDC aDC, LPDWORD aSize, LPWSTR aName) {
  ::SetLastError(ERROR_FILE_NOT_FOUND);
  return FALSE;
}

// The display configuration (CCD) describes desktop monitors and their
// scalers. A phone app is shown on one panel at its native mode, so there is
// no configuration to read: no scaled resolution, and no DirectComposition
// decision that hangs on one.
LONG WINAPI w10m_GetDisplayConfigBufferSizes(UINT32 aFlags, UINT32* aPaths,
                                              UINT32* aModes) {
  if (aPaths) *aPaths = 0;
  if (aModes) *aModes = 0;
  return ERROR_NOT_SUPPORTED;
}

LONG WINAPI w10m_QueryDisplayConfig(UINT32 aFlags, UINT32* aPaths,
                                    void* aPathInfo, UINT32* aModes,
                                    void* aModeInfo, void* aTopology) {
  return ERROR_NOT_SUPPORTED;
}

// ---- Known folders: the app container's own ----
//
// The only folders the engine may use are the container's: LocalAppData is
// its AC folder and RoamingAppData is AC\Roaming -- exactly what the shell
// answered on both phones. GetTempPathW is AC\Temp in a container, so AC is
// its parent. Three system folders come from the environment (below); any
// other folder is outside the package and answered as missing, which
// callers already treat as "no such folder".

static const GUID kW10mLocalAppData = {
    0xF1B32785, 0x6FBA, 0x4FCF, {0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91}};
static const GUID kW10mRoamingAppData = {
    0x3EB685DB, 0x65F9, 0x4CF6, {0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D}};

// Three system folders the engine asks for at startup (the home directory,
// the Windows directory, ProgramData) are in the process environment the
// system gives every app, so they are answered from there, as the shell did.
static const GUID kW10mProfile = {
    0x5E6C858F, 0x0E22, 0x4760, {0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73}};
static const GUID kW10mWindows = {
    0xF38BF404, 0x1D43, 0x42F2, {0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23}};
static const GUID kW10mProgramData = {
    0x62AB5D82, 0xFDC1, 0x4DC3, {0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97}};

static HRESULT w10m_FolderFromEnvironment(const wchar_t* aName,
                                          const wchar_t* aFallback,
                                          PWSTR* aPath) {
  wchar_t value[MAX_PATH + 1] = {};
  DWORD n = ::GetEnvironmentVariableW(aName, value, ARRAYSIZE(value));
  if ((n == 0 || n >= ARRAYSIZE(value)) && aFallback) {
    n = ::GetEnvironmentVariableW(aFallback, value, ARRAYSIZE(value));
  }
  if (n == 0 || n >= ARRAYSIZE(value)) {
    return HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
  }
  while (n > 3 && value[n - 1] == L'\\') {
    value[--n] = L'\0';
  }
  auto* out = static_cast<wchar_t*>(::CoTaskMemAlloc((n + 1) * sizeof(wchar_t)));
  if (!out) {
    return E_OUTOFMEMORY;
  }
  wcscpy_s(out, n + 1, value);
  *aPath = out;
  return S_OK;
}

HRESULT WINAPI w10m_SHGetKnownFolderPath(const GUID& aId, DWORD aFlags,
                                         HANDLE aToken, PWSTR* aPath) {
  if (!aPath) {
    return E_INVALIDARG;
  }
  *aPath = nullptr;
  const wchar_t* envName = nullptr;
  const wchar_t* envFallback = nullptr;
  if (IsEqualGUID(aId, kW10mProfile)) {
    envName = L"USERPROFILE";
  } else if (IsEqualGUID(aId, kW10mWindows)) {
    envName = L"SystemRoot";
    envFallback = L"windir";
  } else if (IsEqualGUID(aId, kW10mProgramData)) {
    envName = L"ProgramData";
    envFallback = L"ALLUSERSPROFILE";
  }
  if (envName) {
    HRESULT hr = w10m_FolderFromEnvironment(envName, envFallback, aPath);
    static volatile LONG notedEnv = 0;
    if (::InterlockedIncrement(&notedEnv) <= 6) {
      char note[MAX_PATH + 64];
      snprintf(note, sizeof(note), "dirs: known folder {%08lx} from %ls: %ls",
               static_cast<unsigned long>(aId.Data1), envName,
               SUCCEEDED(hr) ? *aPath : L"(not set)");
      GeckoW10mNote(note);
    }
    return hr;
  }
  const bool local = IsEqualGUID(aId, kW10mLocalAppData);
  const bool roaming = IsEqualGUID(aId, kW10mRoamingAppData);
  if (!local && !roaming) {
    static volatile LONG noted = 0;
    if (::InterlockedIncrement(&noted) <= 16) {
      char note[64];
      snprintf(note, sizeof(note), "dirs: no known folder {%08lx}",
               static_cast<unsigned long>(aId.Data1));
      GeckoW10mNote(note);
    }
    return HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
  }

  wchar_t temp[MAX_PATH + 1] = {};
  DWORD n = ::GetTempPathW(ARRAYSIZE(temp), temp);
  if (n == 0 || n >= ARRAYSIZE(temp)) {
    return HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
  }
  while (n > 0 && temp[n - 1] == L'\\') {
    temp[--n] = L'\0';
  }
  wchar_t* leaf = wcsrchr(temp, L'\\');
  if (!leaf || _wcsicmp(leaf + 1, L"Temp") != 0) {
    return HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
  }
  *leaf = L'\0';

  const wchar_t* suffix = roaming ? L"\\Roaming" : L"";
  const size_t length = wcslen(temp) + wcslen(suffix) + 1;
  auto* out = static_cast<wchar_t*>(::CoTaskMemAlloc(length * sizeof(wchar_t)));
  if (!out) {
    return E_OUTOFMEMORY;
  }
  wcscpy_s(out, length, temp);
  wcscat_s(out, length, suffix);
  constexpr DWORD kCreate = 0x00008000;  // KF_FLAG_CREATE
  if (aFlags & kCreate) {
    ::CreateDirectoryW(out, nullptr);
  }
  *aPath = out;
  return S_OK;
}

}  // extern "C"

W10M_BIND(CoInitialize, w10m_CoInitialize);
W10M_BIND(NotifyIpInterfaceChange, w10m_NotifyIpInterfaceChange);
W10M_BIND(CancelMibChangeNotify2, w10m_CancelMibChangeNotify2);
W10M_BIND(PowerCreateRequest, w10m_PowerCreateRequest);
W10M_BIND(PowerSetRequest, w10m_PowerSetRequest);
W10M_BIND(PowerClearRequest, w10m_PowerClearRequest);
W10M_BIND(NtReadFile, w10m_NtReadFile);
W10M_BIND(NtWriteFile, w10m_NtWriteFile);
W10M_BIND(NtOpenFile, w10m_NtOpenFile);
W10M_BIND(GetDC, w10m_GetDC);
W10M_BIND(ReleaseDC, w10m_ReleaseDC);
W10M_BIND(GetDeviceCaps, w10m_GetDeviceCaps);
W10M_BIND(GetICMProfileW, w10m_GetICMProfileW);
W10M_BIND(GetDisplayConfigBufferSizes, w10m_GetDisplayConfigBufferSizes);
W10M_BIND(QueryDisplayConfig, w10m_QueryDisplayConfig);
W10M_BIND(SHGetKnownFolderPath, w10m_SHGetKnownFolderPath);

W10M_BIND(MsgWaitForMultipleObjectsEx, w10m_MsgWaitForMultipleObjectsEx);
W10M_BIND(GetSysColor, w10m_GetSysColor);
W10M_BIND(GetCaretBlinkTime, w10m_GetCaretBlinkTime);
W10M_BIND(AvSetMmThreadCharacteristicsA, w10m_AvSetMmThreadCharacteristicsA);
W10M_BIND(AvRevertMmThreadCharacteristics,
          w10m_AvRevertMmThreadCharacteristics);
W10M_BIND(ProcessPrng, w10m_ProcessPrng);
W10M_BIND(VerSetConditionMask, w10m_VerSetConditionMask);
W10M_BIND(RtlFreeHeap, w10m_RtlFreeHeap);
W10M_BIND(RtlInitUnicodeString, w10m_RtlInitUnicodeString);
W10M_BIND(RtlFreeUnicodeString, w10m_RtlFreeUnicodeString);
W10M_BIND(RtlNtStatusToDosError, w10m_RtlNtStatusToDosError);
W10M_BIND(SetRect, w10m_SetRect);
W10M_BIND(SetRectEmpty, w10m_SetRectEmpty);
W10M_BIND(IsRectEmpty, w10m_IsRectEmpty);
W10M_BIND(EqualRect, w10m_EqualRect);
W10M_BIND(InflateRect, w10m_InflateRect);
W10M_BIND(OffsetRect, w10m_OffsetRect);
W10M_BIND(IntersectRect, w10m_IntersectRect);
W10M_BIND(PtInRect, w10m_PtInRect);
W10M_BIND(PathFindFileNameW, w10m_PathFindFileNameW);
W10M_BIND(PathRemoveFileSpecW, w10m_PathRemoveFileSpecW);
W10M_BIND(PathCombineW, w10m_PathCombineW);
W10M_BIND(PathAppendW, w10m_PathAppendW);
W10M_BIND(PathCanonicalizeW, w10m_PathCanonicalizeW);
W10M_BIND(StrStrIW, w10m_StrStrIW);

// ---- Not on the device: answered as the delay-load hook answered them ----

// dwmapi.dll
W10M_ABSENT(DwmExtendFrameIntoClientArea, "dwmapi.dll", INT_PTR, 0);
W10M_ABSENT(DwmFlush, "dwmapi.dll", HRESULT, static_cast<HRESULT>(0x80004005L));
W10M_ABSENT(DwmGetCompositionTimingInfo, "dwmapi.dll", HRESULT, static_cast<HRESULT>(0x80004005L));
W10M_ABSENT(DwmGetWindowAttribute, "dwmapi.dll", INT_PTR, 0);
W10M_ABSENT(DwmInvalidateIconicBitmaps, "dwmapi.dll", INT_PTR, 0);
W10M_ABSENT(DwmSetIconicLivePreviewBitmap, "dwmapi.dll", INT_PTR, 0);
W10M_ABSENT(DwmSetIconicThumbnail, "dwmapi.dll", INT_PTR, 0);
W10M_ABSENT(DwmSetWindowAttribute, "dwmapi.dll", INT_PTR, 0);

// imm32.dll
W10M_ABSENT(ImmAssociateContextEx, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetCompositionFontW, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetCompositionStringA, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetCompositionStringW, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetContext, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetDefaultIMEWnd, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetDescriptionW, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetIMEFileNameW, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetOpenStatus, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmGetProperty, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmNotifyIME, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmReleaseContext, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmSetCandidateWindow, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmSetCompositionFontW, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmSetCompositionWindow, "imm32.dll", INT_PTR, 0);
W10M_ABSENT(ImmSetOpenStatus, "imm32.dll", INT_PTR, 0);

// msimg32.dll
W10M_ABSENT(AlphaBlend, "msimg32.dll", INT_PTR, 0);

// ole32.dll
W10M_ABSENT(CoRegisterChannelHook, "ole32.dll", INT_PTR, 0);

// shlwapi.dll
W10M_ABSENT(PathIsNetworkPathW, "shlwapi.dll", INT_PTR, 0);

// user32.dll
W10M_ABSENT(ActivateKeyboardLayout, "user32.dll", INT_PTR, 0);
W10M_ABSENT(AdjustWindowRectEx, "user32.dll", INT_PTR, 0);
W10M_ABSENT(AnimateWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(BeginPaint, "user32.dll", INT_PTR, 0);
W10M_ABSENT(BringWindowToTop, "user32.dll", INT_PTR, 0);
W10M_ABSENT(BroadcastSystemMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CallNextHookEx, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CallWindowProcW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ClientToScreen, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CloseDesktop, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CloseGestureInfoHandle, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CloseTouchInputHandle, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CreateCaret, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CreateIconIndirect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CreateSyntheticPointerDevice, "user32.dll", INT_PTR, 0);
W10M_ABSENT(CreateWindowExW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(DefWindowProcW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(DestroyCaret, "user32.dll", INT_PTR, 0);
W10M_ABSENT(DestroyIcon, "user32.dll", INT_PTR, 0);
W10M_ABSENT(DestroyWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(DispatchMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(EnableWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(EndPaint, "user32.dll", INT_PTR, 0);
W10M_ABSENT(EnumChildWindows, "user32.dll", INT_PTR, 0);
W10M_ABSENT(EnumThreadWindows, "user32.dll", INT_PTR, 0);
W10M_ABSENT(EnumWindows, "user32.dll", INT_PTR, 0);
W10M_ABSENT(FillRect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(FindWindowExW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(FindWindowW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(FlashWindowEx, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetActiveWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetAncestor, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetCapture, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClassInfoW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClassLongW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClassNameW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClassWord, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClientRect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClipboardData, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetClipboardSequenceNumber, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetCursorInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetCursorPos, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetDlgItem, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetDoubleClickTime, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetFocus, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetForegroundWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetGestureInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetGUIThreadInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetIconInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetKeyboardLayout, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetKeyboardLayoutList, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetKeyboardLayoutNameA, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetKeyboardLayoutNameW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetKeyboardState, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetLayeredWindowAttributes, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetMenu, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetMessageExtraInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetMessagePos, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetMessageTime, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetMonitorInfoA, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetOpenClipboardWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetParent, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetPointerFrameTouchInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetPointerType, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetPropW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetQueueStatus, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetRawInputData, "user32.dll", UINT, static_cast<UINT>(-1));
W10M_ABSENT(GetRawInputDeviceInfoA, "user32.dll", UINT, static_cast<UINT>(-1));
W10M_ABSENT(GetRawInputDeviceInfoW, "user32.dll", UINT, static_cast<UINT>(-1));
W10M_ABSENT(GetRawInputDeviceList, "user32.dll", UINT, static_cast<UINT>(-1));
W10M_ABSENT(GetSystemMenu, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetThreadDesktop, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetTopWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetTouchInputInfo, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetUpdateRect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetUserObjectInformationW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowDC, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowLongW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowPlacement, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowRect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowRgn, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowTextLengthW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowTextW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(GetWindowThreadProcessId, "user32.dll", INT_PTR, 0);
W10M_ABSENT(InjectSyntheticPointerInput, "user32.dll", INT_PTR, 0);
W10M_ABSENT(InSendMessage, "user32.dll", INT_PTR, 0);
W10M_ABSENT(InSendMessageEx, "user32.dll", INT_PTR, 0);
W10M_ABSENT(InvalidateRect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(IsChild, "user32.dll", INT_PTR, 0);
W10M_ABSENT(IsIconic, "user32.dll", INT_PTR, 0);
W10M_ABSENT(IsWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(IsWindowEnabled, "user32.dll", INT_PTR, 0);
W10M_ABSENT(IsWindowVisible, "user32.dll", INT_PTR, 0);
W10M_ABSENT(KillTimer, "user32.dll", INT_PTR, 0);
W10M_ABSENT(LoadCursorW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(LoadIconW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(LoadImageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(LoadKeyboardLayoutA, "user32.dll", INT_PTR, 0);
W10M_ABSENT(MapWindowPoints, "user32.dll", INT_PTR, 0);
W10M_ABSENT(MessageBeep, "user32.dll", INT_PTR, 0);
W10M_ABSENT(MessageBoxW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(MoveWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(MsgWaitForMultipleObjects, "user32.dll", INT_PTR, 0);
W10M_ABSENT(NotifyWinEvent, "user32.dll", INT_PTR, 0);
W10M_ABSENT(OpenInputDesktop, "user32.dll", INT_PTR, 0);
W10M_ABSENT(PeekMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(PostMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(PostQuitMessage, "user32.dll", INT_PTR, 0);
W10M_ABSENT(PrintWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RedrawWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterClassExW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterClassW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterDeviceNotificationW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterPowerSettingNotification, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterRawInputDevices, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterTouchWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RegisterWindowMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ReleaseCapture, "user32.dll", INT_PTR, 0);
W10M_ABSENT(RemovePropW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ReplyMessage, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ScreenToClient, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SendInput, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SendMessageTimeoutW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SendMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SendNotifyMessageW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetCapture, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetCaretPos, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetClassLongW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetCursor, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetCursorPos, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetFocus, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetForegroundWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetGestureConfig, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetKeyboardState, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetMenuItemInfoW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetParent, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetPropW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetSysColors, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetThreadDesktop, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetTimer, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetWindowLongW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetWindowPlacement, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetWindowPos, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetWindowsHookExW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetWindowTextW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(SetWinEventHook, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ShowCaret, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ShowCursor, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ShowWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ToUnicodeEx, "user32.dll", INT_PTR, 0);
W10M_ABSENT(TrackMouseEvent, "user32.dll", INT_PTR, 0);
W10M_ABSENT(TrackPopupMenu, "user32.dll", INT_PTR, 0);
W10M_ABSENT(TranslateMessage, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UnhookWindowsHookEx, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UnhookWinEvent, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UnloadKeyboardLayout, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UnregisterClassW, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UnregisterDeviceNotification, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UnregisterPowerSettingNotification, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UpdateLayeredWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(UpdateWindow, "user32.dll", INT_PTR, 0);
W10M_ABSENT(ValidateRect, "user32.dll", INT_PTR, 0);
W10M_ABSENT(WaitForInputIdle, "user32.dll", INT_PTR, 0);
W10M_ABSENT(WindowFromPoint, "user32.dll", INT_PTR, 0);

// uxtheme.dll
W10M_ABSENT(BeginPanningFeedback, "uxtheme.dll", INT_PTR, 0);
W10M_ABSENT(CloseThemeData, "uxtheme.dll", HRESULT, static_cast<HRESULT>(0x80004005L));
W10M_ABSENT(EndPanningFeedback, "uxtheme.dll", INT_PTR, 0);
W10M_ABSENT(GetThemeColor, "uxtheme.dll", HRESULT, static_cast<HRESULT>(0x80004005L));
W10M_ABSENT(OpenThemeData, "uxtheme.dll", INT_PTR, 0);
W10M_ABSENT(UpdatePanningFeedback, "uxtheme.dll", INT_PTR, 0);

// winmm.dll
W10M_ABSENT(midiInAddBuffer, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInClose, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInGetDevCapsW, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInGetNumDevs, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInMessage, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInOpen, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInPrepareHeader, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInReset, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInStart, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInStop, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiInUnprepareHeader, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutClose, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutGetDevCapsW, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutGetNumDevs, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutLongMsg, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutMessage, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutOpen, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutPrepareHeader, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutReset, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutShortMsg, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(midiOutUnprepareHeader, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(PlaySoundW, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveInGetDevCapsA, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveInGetNumDevs, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveInMessage, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutClose, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutGetDevCapsA, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutGetDevCapsW, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutGetNumDevs, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutGetPosition, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutMessage, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutOpen, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutPause, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutPrepareHeader, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutReset, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutRestart, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutUnprepareHeader, "winmm.dll", INT_PTR, 0);
W10M_ABSENT(waveOutWrite, "winmm.dll", INT_PTR, 0);

// ---- On the device, but never used here: failed up front ----

// advapi32.dll
W10M_FAIL(CloseServiceHandle, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(CreatePrivateObjectSecurityEx, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(CredDeleteA, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(CredFree, "advapi32.dll", INT_PTR, 0);
W10M_FAIL(CredReadA, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(CredWriteA, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(DestroyPrivateObjectSecurity, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(LogonUserW, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(OpenServiceW, "advapi32.dll", INT_PTR, 0);
W10M_FAIL(QueryServiceStatus, "advapi32.dll", BOOL, FALSE);
W10M_FAIL(RegRenameKey, "advapi32.dll", LONG, ERROR_CALL_NOT_IMPLEMENTED);
W10M_FAIL(TraceEvent, "advapi32.dll", ULONG, ERROR_SUCCESS);

// cfgmgr32.dll
W10M_FAIL(CM_Get_Device_IDW, "cfgmgr32.dll", DWORD, 0x13);

// comdlg32.dll
W10M_FAIL(ChooseColorW, "comdlg32.dll", BOOL, FALSE);

// credui.dll
W10M_FAIL(CredUIPromptForWindowsCredentialsW, "credui.dll", DWORD, ERROR_NOT_SUPPORTED);

// dbghelp.dll
W10M_FAIL(SymFromAddr, "dbghelp.dll", BOOL, FALSE);

// dnsapi.dll
W10M_FAIL(DnsQuery_A, "dnsapi.dll", LONG, ERROR_NOT_SUPPORTED);

// gdi32.dll -- the desktop widget's painting and GDI font paths; this port
// draws through Direct2D and DirectWrite, and its widget is headless.
W10M_FAIL(BitBlt, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(ChoosePixelFormat, "gdi32.dll", int, 0);
W10M_FAIL(CreateBitmap, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateCompatibleBitmap, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateCompatibleDC, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateDCW, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateDIBSection, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateDIBitmap, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateFontIndirectW, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateRectRgn, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(CreateSolidBrush, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(DeleteDC, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(DeleteObject, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(ExtCreateRegion, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(ExtSelectClipRgn, "gdi32.dll", int, ERROR);
W10M_FAIL(ExtTextOutW, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(GdiFlush, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(GetCharWidth32A, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(GetClipBox, "gdi32.dll", int, ERROR);
W10M_FAIL(GetClipRgn, "gdi32.dll", int, -1);
W10M_FAIL(GetCurrentObject, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(GetDIBits, "gdi32.dll", int, 0);
W10M_FAIL(GetFontData, "gdi32.dll", DWORD, GDI_ERROR);
W10M_FAIL(GetFontUnicodeRanges, "gdi32.dll", DWORD, 0);
W10M_FAIL(GetGlyphIndicesW, "gdi32.dll", DWORD, GDI_ERROR);
W10M_FAIL(GetGlyphOutlineW, "gdi32.dll", DWORD, GDI_ERROR);
W10M_FAIL(GetGraphicsMode, "gdi32.dll", int, 0);
W10M_FAIL(GetObjectW, "gdi32.dll", int, 0);
W10M_FAIL(GetOutlineTextMetricsA, "gdi32.dll", UINT, 0);
W10M_FAIL(GetPixel, "gdi32.dll", DWORD, CLR_INVALID);
W10M_FAIL(GetRandomRgn, "gdi32.dll", int, -1);
W10M_FAIL(GetRegionData, "gdi32.dll", DWORD, 0);
W10M_FAIL(GetRgnBox, "gdi32.dll", int, ERROR);
W10M_FAIL(GetStockObject, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(GetTextMetricsW, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(GetWorldTransform, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(IntersectClipRect, "gdi32.dll", int, ERROR);
W10M_FAIL(ModifyWorldTransform, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(OffsetRgn, "gdi32.dll", int, ERROR);
W10M_FAIL(RestoreDC, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(SaveDC, "gdi32.dll", int, 0);
W10M_FAIL(SelectClipRgn, "gdi32.dll", int, ERROR);
W10M_FAIL(SelectObject, "gdi32.dll", INT_PTR, 0);
W10M_FAIL(SetBkMode, "gdi32.dll", int, 0);
W10M_FAIL(SetGraphicsMode, "gdi32.dll", int, 0);
W10M_FAIL(SetMapMode, "gdi32.dll", int, 0);
W10M_FAIL(SetPixelFormat, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(SetTextAlign, "gdi32.dll", UINT, GDI_ERROR);
W10M_FAIL(SetTextColor, "gdi32.dll", DWORD, CLR_INVALID);
W10M_FAIL(SetWorldTransform, "gdi32.dll", BOOL, FALSE);
W10M_FAIL(StretchDIBits, "gdi32.dll", int, 0);
W10M_FAIL(SwapBuffers, "gdi32.dll", BOOL, FALSE);

// hid.dll
W10M_FAIL(HidD_FreePreparsedData, "hid.dll", BOOLEAN, FALSE);
W10M_FAIL(HidD_GetPreparsedData, "hid.dll", BOOLEAN, FALSE);
W10M_FAIL(HidP_GetCaps, "hid.dll", LONG, static_cast<LONG>(0xC0110001L));

// iphlpapi.dll
W10M_FAIL(GetIpInterfaceTable, "iphlpapi.dll", DWORD, ERROR_NOT_SUPPORTED);
W10M_FAIL(if_indextoname, "iphlpapi.dll", INT_PTR, 0);

// kernel32.dll
W10M_FAIL(CancelSynchronousIo, "kernel32.dll", BOOL, FALSE);
W10M_FAIL(GetApplicationRestartSettings, "kernel32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(GetNamedPipeServerProcessId, "kernel32.dll", BOOL, FALSE);
W10M_FAIL(IsProcessInJob, "kernel32.dll", BOOL, FALSE);
W10M_FAIL(K32GetProcessImageFileNameW, "kernel32.dll", DWORD, 0);
W10M_FAIL(QueryDosDeviceW, "kernel32.dll", DWORD, 0);
W10M_FAIL(QueryInformationJobObject, "kernel32.dll", BOOL, FALSE);
W10M_FAIL(QueryProcessCycleTime, "kernel32.dll", BOOL, FALSE);
W10M_FAIL(RegisterApplicationRestart, "kernel32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(WTSGetActiveConsoleSessionId, "kernel32.dll", DWORD, 0xFFFFFFFF);

// msi.dll
W10M_FAIL(MsiCloseHandle, "msi.dll", UINT, ERROR_SUCCESS);
W10M_FAIL(MsiDatabaseOpenViewW, "msi.dll", UINT, ERROR_CALL_NOT_IMPLEMENTED);
W10M_FAIL(MsiGetProductInfoW, "msi.dll", UINT, 1605);
W10M_FAIL(MsiOpenDatabaseW, "msi.dll", UINT, ERROR_CALL_NOT_IMPLEMENTED);
W10M_FAIL(MsiRecordGetStringW, "msi.dll", UINT, ERROR_CALL_NOT_IMPLEMENTED);
W10M_FAIL(MsiViewExecute, "msi.dll", UINT, ERROR_CALL_NOT_IMPLEMENTED);
W10M_FAIL(MsiViewFetch, "msi.dll", UINT, ERROR_CALL_NOT_IMPLEMENTED);

// netapi32.dll
W10M_FAIL(NetApiBufferFree, "netapi32.dll", DWORD, 0);
W10M_FAIL(NetUserGetInfo, "netapi32.dll", DWORD, ERROR_CALL_NOT_IMPLEMENTED);

// ntdll.dll
W10M_FAIL(NtCancelIoFileEx, "ntdll.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(NtDeviceIoControlFile, "ntdll.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(NtOpenDirectoryObject, "ntdll.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(NtQueryDirectoryObject, "ntdll.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(NtQueryObject, "ntdll.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(NtQuerySystemInformation, "ntdll.dll", LONG, static_cast<LONG>(0xC0000002L));

// ole32.dll -- OLE's clipboard and drag and drop, for the desktop widget;
// the shell's ClipboardBridge does the clipboard here, over WinRT.
W10M_FAIL(CoAllowSetForegroundWindow, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(CoGetCallerTID, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(DoDragDrop, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleDuplicateData, "ole32.dll", INT_PTR, 0);
W10M_FAIL(OleFlushClipboard, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleGetClipboard, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleInitialize, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleQueryLinkFromData, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleSetClipboard, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleUninitialize, "ole32.dll", INT_PTR, 0);
W10M_FAIL(RegisterDragDrop, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(ReleaseStgMedium, "ole32.dll", INT_PTR, 0);
W10M_FAIL(RevokeDragDrop, "ole32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));

// oleacc.dll
W10M_FAIL(CreateStdAccessibleObject, "oleacc.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(LresultFromObject, "oleacc.dll", INT_PTR, static_cast<HRESULT>(0x80004001L));

// oleaut32.dll -- imported by ordinal, linked by name.
W10M_FAIL(CreateStdDispatch, "oleaut32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(DispGetIDsOfNames, "oleaut32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(OleCreatePropertyFrame, "oleaut32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));

// propsys.dll
W10M_FAIL(PropVariantToString, "propsys.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(VariantCompare, "propsys.dll", INT_PTR, 0);

// secur32.dll
W10M_FAIL(GetUserNameExW, "secur32.dll", BOOLEAN, FALSE);
W10M_FAIL(LsaConnectUntrusted, "secur32.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(LsaDeregisterLogonProcess, "secur32.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(LsaFreeReturnBuffer, "secur32.dll", LONG, static_cast<LONG>(0xC0000002L));
W10M_FAIL(LsaLogonUser, "secur32.dll", LONG, static_cast<LONG>(0xC0000002L));

// setupapi.dll
W10M_FAIL(SetupDiDestroyDeviceInfoList, "setupapi.dll", BOOL, TRUE);
W10M_FAIL(SetupDiEnumDeviceInfo, "setupapi.dll", BOOL, FALSE);
W10M_FAIL(SetupDiEnumDeviceInterfaces, "setupapi.dll", BOOL, FALSE);
W10M_FAIL(SetupDiGetClassDevsW, "setupapi.dll", INT_PTR, -1);
W10M_FAIL(SetupDiGetDeviceInterfaceDetailW, "setupapi.dll", BOOL, FALSE);
W10M_FAIL(SetupDiGetDevicePropertyW, "setupapi.dll", BOOL, FALSE);
W10M_FAIL(SetupDiGetDeviceRegistryPropertyW, "setupapi.dll", BOOL, FALSE);
W10M_FAIL(SetupDiOpenDevRegKey, "setupapi.dll", INT_PTR, -1);

// shcore.dll -- per-monitor DPI, asked of a monitor handle the headless
// widget never has; callers keep the 96 they start with.
W10M_FAIL(GetDpiForMonitor, "shcore.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(GetScaleFactorForMonitor, "shcore.dll", HRESULT, static_cast<HRESULT>(0x80004001L));

// shell32.dll
W10M_FAIL(DragQueryFileW, "shell32.dll", UINT, 0);
W10M_FAIL(GetCurrentProcessExplicitAppUserModelID, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004005L));
W10M_FAIL(ILCreateFromPathW, "shell32.dll", INT_PTR, 0);
W10M_FAIL(ILFree, "shell32.dll", INT_PTR, 0);
W10M_FAIL(SetCurrentProcessExplicitAppUserModelID, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHAddToRecentDocs, "shell32.dll", INT_PTR, 0);
W10M_FAIL(SHChangeNotify, "shell32.dll", INT_PTR, 0);
W10M_FAIL(SHCreateItemFromParsingName, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(Shell_NotifyIconW, "shell32.dll", BOOL, FALSE);
W10M_FAIL(ShellExecuteExW, "shell32.dll", BOOL, FALSE);
W10M_FAIL(SHGetFileInfoW, "shell32.dll", INT_PTR, 0);
W10M_FAIL(SHGetFolderPathW, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHGetPathFromIDListW, "shell32.dll", BOOL, FALSE);
W10M_FAIL(SHGetPropertyStoreForWindow, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHGetSpecialFolderLocation, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHGetSpecialFolderPathA, "shell32.dll", BOOL, FALSE);
W10M_FAIL(SHGetStockIconInfo, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHOpenFolderAndSelectItems, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHParseDisplayName, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));
W10M_FAIL(SHQueryUserNotificationState, "shell32.dll", HRESULT, static_cast<HRESULT>(0x80004001L));

// shlwapi.dll
W10M_FAIL(AssocQueryStringW, "shlwapi.dll", HRESULT, static_cast<HRESULT>(0x80070483L));
W10M_FAIL(IsOS, "shlwapi.dll", BOOL, FALSE);
W10M_FAIL(PathUnExpandEnvStringsW, "shlwapi.dll", BOOL, FALSE);

// urlmon.dll
W10M_FAIL(CoInternetParseUrl, "urlmon.dll", HRESULT, static_cast<HRESULT>(0x80004001L));

// user32.dll -- the Win32 clipboard and monitors, for the desktop widget.
W10M_FAIL(CloseClipboard, "user32.dll", BOOL, FALSE);
W10M_FAIL(DisplayConfigGetDeviceInfo, "user32.dll", LONG, ERROR_NOT_SUPPORTED);
W10M_FAIL(EnumDisplaySettingsW, "user32.dll", BOOL, FALSE);
W10M_FAIL(GetClipboardFormatNameW, "user32.dll", int, 0);
W10M_FAIL(IsClipboardFormatAvailable, "user32.dll", BOOL, FALSE);
W10M_FAIL(MonitorFromPoint, "user32.dll", INT_PTR, 0);
W10M_FAIL(MonitorFromRect, "user32.dll", INT_PTR, 0);
W10M_FAIL(MonitorFromWindow, "user32.dll", INT_PTR, 0);
W10M_FAIL(OpenClipboard, "user32.dll", BOOL, FALSE);
W10M_FAIL(RegisterClipboardFormatW, "user32.dll", UINT, 0);
W10M_FAIL(SystemParametersInfoA, "user32.dll", BOOL, FALSE);

// userenv.dll
W10M_FAIL(CreateEnvironmentBlock, "userenv.dll", BOOL, FALSE);
W10M_FAIL(DestroyEnvironmentBlock, "userenv.dll", BOOL, FALSE);

// version.dll
W10M_FAIL(GetFileVersionInfoSizeW, "version.dll", DWORD, 0);

// wintrust.dll
W10M_FAIL(WTHelperProvDataFromStateData, "wintrust.dll", INT_PTR, 0);

// ws2_32.dll
W10M_FAIL(WSCEnumProtocols, "ws2_32.dll", int, -1);
W10M_FAIL(WSCGetProviderInfo, "ws2_32.dll", int, -1);
W10M_FAIL(WSCGetProviderPath, "ws2_32.dll", int, -1);

// wtsapi32.dll
W10M_FAIL(WTSRegisterSessionNotification, "wtsapi32.dll", BOOL, FALSE);
W10M_FAIL(WTSUnRegisterSessionNotification, "wtsapi32.dll", BOOL, FALSE);

