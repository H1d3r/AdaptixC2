#pragma once

#define HASH_LIB_NTDLL                               0x5ba5277d
#define HASH_LIB_KERNEL32                            0x210bf885
#define HASH_LIB_IPHLPAPI                            0x7717fdd4
#define HASH_LIB_ADVAPI32                            0x282b5f79
#define HASH_LIB_MSVCRT                              0xed382ddc
#define HASH_LIB_AMSI                                0xf154d169


//ntdll
#define HASH_FUNC_NTCLOSE                            0xb7a72d2d
#define HASH_FUNC_NTCONTINUE                         0x630d3bda
#define HASH_FUNC_NTFREEVIRTUALMEMORY                0x3b0f9db9
#define HASH_FUNC_NTQUERYINFORMATIONPROCESS          0x328cac70
#define HASH_FUNC_NTQUERYSYSTEMINFORMATION           0xcbd0f4d6
#define HASH_FUNC_NTOPENPROCESS                      0xaa16c2a6
#define HASH_FUNC_NTOPENPROCESSTOKEN                 0xde63bd29
#define HASH_FUNC_NTOPENTHREADTOKEN                  0xacc8e260
#define HASH_FUNC_NTTERMINATETHREAD                  0x1986a3b6
#define HASH_FUNC_NTTERMINATEPROCESS                 0xc417a8ff
#define HASH_FUNC_RTLGETVERSION                      0xe8ba5f6d
#define HASH_FUNC_RTLEXITUSERTHREAD                  0xfc0d7596
#define HASH_FUNC_RTLEXITUSERPROCESS                 0x1599bedf
#define HASH_FUNC_RTLIPV4STRINGTOADDRESSA            0xddf3440b
#define HASH_FUNC_RTLRANDOMEX                        0x13a5c85
#define HASH_FUNC_RTLNTSTATUSTODOSERROR              0x2d3ed33e
#define HASH_FUNC_NTFLUSHINSTRUCTIONCACHE            0xcb9e1b0f
#define HASH_FUNC_NTALLOCATEVIRTUALMEMORY            0x7c84189a
#define HASH_FUNC_NTPROTECTVIRTUALMEMORY             0x6970cf36
#define HASH_FUNC_NTWAITFORSINGLEOBJECT              0x7fea8fca

//kernel32
#define HASH_FUNC_CONNECTNAMEDPIPE                   0x80530310
#define HASH_FUNC_COPYFILEA                          0x468556b1
#define HASH_FUNC_CREATEDIRECTORYA                   0x142a91ff
#define HASH_FUNC_CREATEEVENTA                       0x8b39370a
#define HASH_FUNC_CREATEFILEA                        0x1e4f6088
#define HASH_FUNC_CREATENAMEDPIPEA                   0x6d63251d
#define HASH_FUNC_CREATEPIPE                         0x89b3bd97
#define HASH_FUNC_CREATEPROCESSA                     0x6f118749
#define HASH_FUNC_CREATETHREAD                       0xa93232a1
#define HASH_FUNC_DELETECRITICALSECTION              0x7be780c6
#define HASH_FUNC_DELETEFILEA                        0x2f8ea1a9
#define HASH_FUNC_DISCONNECTNAMEDPIPE                0x37668cf0
#define HASH_FUNC_ENTERCRITICALSECTION               0x151e4d3
#define HASH_FUNC_FINDCLOSE                          0x7f4067ca
#define HASH_FUNC_FINDFIRSTFILEA                     0x75c5e43f
#define HASH_FUNC_FINDNEXTFILEA                      0x80f256d4
#define HASH_FUNC_FREELIBRARY                        0x7cf3d0aa
#define HASH_FUNC_FLUSHFILEBUFFERS                   0x8c321682
#define HASH_FUNC_GETACP                             0xf27a2409
#define HASH_FUNC_GETCOMPUTERNAMEEXA                 0x61fe2be3
#define HASH_FUNC_GETCURRENTDIRECTORYA               0xc679146c
#define HASH_FUNC_GETDRIVETYPEA                      0x17a71810
#define HASH_FUNC_GETEXITCODEPROCESS                 0xad2b88c9
#define HASH_FUNC_GETEXITCODETHREAD                  0x9073d940
#define HASH_FUNC_GETFILESIZE                        0xd4b4bae
#define HASH_FUNC_GETFILEATTRIBUTESA                 0x1866dabd
#define HASH_FUNC_GETFULLPATHNAMEA                   0x679f2b37
#define HASH_FUNC_GETLASTERROR                       0x818c2073
#define HASH_FUNC_GETLOGICALDRIVES                   0xa834b81d
#define HASH_FUNC_GETOEMCP                           0x8a3bae49
#define HASH_FUNC_K32GETMODULEBASENAMEA              0xc07798e6
#define HASH_FUNC_GETMODULEBASENAMEA                 0xcb8e196
#define HASH_FUNC_GETMODULEHANDLEA                   0x2a386c66
#define HASH_FUNC_GETPROCADDRESS                     0x4270544f
#define HASH_FUNC_GETLOCALTIME                       0x91e9ae4f
#define HASH_FUNC_GETSYSTEMTIMEASFILETIME            0xf3731daa
#define HASH_FUNC_GETTICKCOUNT                       0xa6e2f429
#define HASH_FUNC_GETTIMEZONEINFORMATION             0xf647fb64
#define HASH_FUNC_GETUSERNAMEA                       0xccb61f4
#define HASH_FUNC_HEAPALLOC                          0xcaaa45dc
#define HASH_FUNC_HEAPCREATE                         0xf2700707
#define HASH_FUNC_HEAPDESTROY                        0xbbd2eafd
#define HASH_FUNC_HEAPREALLOC                        0x4c6dcfd5
#define HASH_FUNC_HEAPFREE                           0xca3822b5
#define HASH_FUNC_INITIALIZECRITICALSECTION          0xd35ac087
#define HASH_FUNC_ISWOW64PROCESS                     0x1c6c7b7
#define HASH_FUNC_LOADLIBRARYA                       0x4b66ae6b
#define HASH_FUNC_LOCALALLOC                         0xf4c06aeb
#define HASH_FUNC_LOCALFREE                          0x4eeb3d20
#define HASH_FUNC_LOCALREALLOC                       0x2ca8f720
#define HASH_FUNC_LEAVECRITICALSECTION               0x74ccad40
#define HASH_FUNC_MOVEFILEA                          0x12f3ac8d
#define HASH_FUNC_MULTIBYTETOWIDECHAR                0x86c86f7c
#define HASH_FUNC_PEEKNAMEDPIPE                      0x23e88ded
#define HASH_FUNC_READFILE                           0x93ff1f11
#define HASH_FUNC_REMOVEDIRECTORYA                   0x1792df39
#define HASH_FUNC_RTLCAPTURECONTEXT                  0x385250be
#define HASH_FUNC_SETCURRENTDIRECTORYA               0x7423e918
#define HASH_FUNC_SETEVENT                           0xb85076a3
#define HASH_FUNC_TRYENTERCRITICALSECTION            0xbbe9770
#define HASH_FUNC_RESETEVENT                         0x1f6029d8
#define HASH_FUNC_SETNAMEDPIPEHANDLESTATE            0xd3dd23a1
#define HASH_FUNC_SLEEP                              0x1740c0c
#define HASH_FUNC_VIRTUALALLOC                       0x39f11de7
#define HASH_FUNC_VIRTUALFREE                        0xe708ddbc
#define HASH_FUNC_WAITFORSINGLEOBJECT                0x1d20ae68
#define HASH_FUNC_WAITNAMEDPIPEA                     0xd014db1c
#define HASH_FUNC_WIDECHARTOMULTIBYTE                0x48eb8bbc
#define HASH_FUNC_WRITEFILE                          0x8e9c427e
#define HASH_FUNC_CREATETIMERQUEUE                   0x4e7f7def
#define HASH_FUNC_CREATETIMERQUEUETIMER              0xb02d130e
#define HASH_FUNC_DELETETIMERQUEUE                   0xe82d316c
#define HASH_FUNC_VIRTUALPROTECT                     0x7be9c7bd
#define HASH_FUNC_SETPROCESSVALIDCALLTARGETS         0xe1560e47

// iphlpapi
#define HASH_FUNC_GETADAPTERSINFO                    0xfb0819f5

// advapi32
#define HASH_FUNC_ALLOCATEANDINITIALIZESID           0xe57be5ff
#define HASH_FUNC_GETTOKENINFORMATION                0x135ce4da
#define HASH_FUNC_INITIALIZESECURITYDESCRIPTOR       0x8ad287c
#define HASH_FUNC_IMPERSONATELOGGEDONUSER            0x2d1b4e88
#define HASH_FUNC_FREESID                            0xdb03f817
#define HASH_FUNC_LOOKUPACCOUNTSIDA                  0x11db4a3d
#define HASH_FUNC_REVERTTOSELF                       0x96da6838
#define HASH_FUNC_SETTHREADTOKEN                     0x594c8118
#define HASH_FUNC_SETENTRIESINACLA                   0xfe08ea03
#define HASH_FUNC_SETSECURITYDESCRIPTORDACL          0x6de37aea
#define HASH_FUNC_DUPLICATETOKENEX                   0xfd94480c
#define HASH_FUNC_CREATEPROCESSASUSERA               0x168f45fa
#define HASH_FUNC_CREATEPROCESSWITHTOKENW            0x79238bba
#define HASH_FUNC_SYSTEMFUNCTION032                  0x66f2e55
#define HASH_FUNC_ETWEVENTWRITE                      0xa7babe90
#define HASH_FUNC_AMSISCANBUFFER                     0xae0c47dc

// msvcrt
#if defined(DEBUG)
#define HASH_FUNC_PRINTF                             0xe4164686
#endif
#define HASH_FUNC_VSNPRINTF                          0x9edb569f
#define HASH_FUNC__SNPRINTF                          0x17897e66

// BOF
#define HASH_FUNC_BEACONDATAPARSE                    0x6000e5d0
#define HASH_FUNC_BEACONDATAINT                      0xf995a720
#define HASH_FUNC_BEACONDATASHORT                    0x6046d007
#define HASH_FUNC_BEACONDATALENGTH                   0x231b1e39
#define HASH_FUNC_BEACONDATAEXTRACT                  0xf5a26410
#define HASH_FUNC_BEACONFORMATALLOC                  0x845072d1
#define HASH_FUNC_BEACONFORMATRESET                  0x85a18c29
#define HASH_FUNC_BEACONFORMATAPPEND                 0xf6a5819c
#define HASH_FUNC_BEACONFORMATPRINTF                 0x95879f79
#define HASH_FUNC_BEACONFORMATTOSTRING               0xd96fbb9e
#define HASH_FUNC_BEACONFORMATFREE                   0xd09e2426
#define HASH_FUNC_BEACONFORMATINT                    0xd5e91af1
#define HASH_FUNC_BEACONOUTPUT                       0xbbc6716c
#define HASH_FUNC_BEACONPRINTF                       0xbe2ea0ae
#define HASH_FUNC_BEACONUSETOKEN                     0x4b645aeb
#define HASH_FUNC_BEACONREVERTTOKEN                  0xde070994
#define HASH_FUNC_BEACONISADMIN                      0x170bb620
#define HASH_FUNC_BEACONGETSPAWNTO                   0x93e015c9
#define HASH_FUNC_BEACONINJECTPROCESS                0x781ca4b9
#define HASH_FUNC_BEACONINJECTTEMPORARYPROCESS       0xed93ad3a
#define HASH_FUNC_BEACONSPAWNTEMPORARYPROCESS        0x605e40e6
#define HASH_FUNC_BEACONCLEANUPPROCESS               0x32c0f4e2
#define HASH_FUNC_TOWIDECHAR                         0xc3db417f
#define HASH_FUNC_BEACONINFORMATION                  0x834845c3
#define HASH_FUNC_BEACONADDVALUE                     0x4d6b2a63
#define HASH_FUNC_BEACONGETVALUE                     0x49136798
#define HASH_FUNC_BEACONREMOVEVALUE                  0xed4d94c6
#define HASH_FUNC_LOADLIBRARYA                       0x4b66ae6b
#define HASH_FUNC_GETPROCADDRESS                     0x4270544f
#define HASH_FUNC_GETMODULEHANDLEA                   0x2a386c66
#define HASH_FUNC_FREELIBRARY                        0x7cf3d0aa
#define HASH_FUNC___C_SPECIFIC_HANDLER               0x37458d96
#define HASH_FUNC_AXADDSCREENSHOT                    0x13635b35
#define HASH_FUNC_AXDOWNLOADMEMORY                   0x6b0b65f
// Async BOF
#define HASH_FUNC_BEACONREGISTERTHREADCALLBACK       0x37870b87
#define HASH_FUNC_BEACONUNREGISTERTHREADCALLBACK     0xdb587d48
#define HASH_FUNC_BEACONWAKEUP                       0xa90c3228
#define HASH_FUNC_BEACONGETSTOPJOBEVENT              0x5277061e

// wininet
#define HASH_FUNC_INTERNETOPENA                      0x16074211
#define HASH_FUNC_INTERNETCONNECTA                   0xd687649
#define HASH_FUNC_HTTPOPENREQUESTA                   0x78537311
#define HASH_FUNC_HTTPSENDREQUESTA                   0x98ff17c9
#define HASH_FUNC_INTERNETSETOPTIONA                 0x745a5cc2
#define HASH_FUNC_INTERNETQUERYOPTIONA               0x1534a32c
#define HASH_FUNC_HTTPQUERYINFOA                     0x8d4822f6
#define HASH_FUNC_INTERNETQUERYDATAAVAILABLE         0xc4e8180f
#define HASH_FUNC_INTERNETCLOSEHANDLE                0x9aee4c9e
#define HASH_FUNC_INTERNETREADFILE                   0x545bbcb8

// ws2_32
#define HASH_FUNC_WSASTARTUP                         0xb191c73
#define HASH_FUNC_WSACLEANUP                         0x35273946
#define HASH_FUNC_SOCKET                             0x9ed0711c
#define HASH_FUNC_GETHOSTBYNAME                      0xc000966f
#define HASH_FUNC_IOCTLSOCKET                        0xebe30b59
#define HASH_FUNC_CONNECT                            0xc9ca989f
#define HASH_FUNC_SETSOCKOPT                         0x5b848c2
#define HASH_FUNC_GETSOCKOPT                         0x75371656
#define HASH_FUNC_WSAGETLASTERROR                    0x5fb560dc
#define HASH_FUNC_CLOSESOCKET                        0xae732e52
#define HASH_FUNC_SELECT                             0x9e018eb5
#define HASH_FUNC___WSAFDISSET                       0x3b8b2eae
#define HASH_FUNC_SHUTDOWN                           0x9687dd11
#define HASH_FUNC_RECV                               0x3561c8a5
#define HASH_FUNC_SEND                               0x35603d7f
#define HASH_FUNC_ACCEPT                             0xc0278885
#define HASH_FUNC_BIND                               0x35697c10
#define HASH_FUNC_LISTEN                             0xee0832e2
#define HASH_FUNC_RECVFROM                           0x958fec19
#define HASH_FUNC_SENDTO                             0x9e7f7840

// (H) Thread masking
#define HASH_FUNC_RESUMETHREAD                       0x74162a6e

// (I) PPID spoofing
#define HASH_FUNC_INITIALIZEPROCTHREADATTRIBUTELIST  0x5ca2ca33
#define HASH_FUNC_UPDATEPROCTHREADATTRIBUTE          0x09c91a68
#define HASH_FUNC_DELETEPROCTHREADATTRIBUTELIST      0x281072f4
#define HASH_FUNC_OPENPROCESS                        0x7136fdd6