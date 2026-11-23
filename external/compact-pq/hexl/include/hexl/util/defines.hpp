#pragma once
#if defined(_MSC_VER)
#define HEXL_USE_MSVC
#else
#define HEXL_USE_GNU
#endif
#define HEXL_UNUSED(x) (void)(x)
