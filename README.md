
Writeups for Hack The Box machines I've completed.

| Machine | OS | Difficulty | Key Techniques |
|---|---|---|---|
| [Voleur](./Voleur) | Windows (AD) | Medium | Kerberoasting, deleted-object reanimation, DPAPI, NTDS extraction |
| [Keeper](./Keeper) | Linux | Easy | RT default creds, credential reuse, CVE-2023-32784 (KeePass memory dump), PuTTY key conversion |
| [Headless](./Headless) | Linux | Easy | Blind XSS cookie theft, command injection, relative-path sudo exploit |
| [Cascade](./Cascade) | Windows (AD) | Medium | Anonymous LDAP full dump, custom-attribute password leak, VNC DES password reversal, custom crypto DLL reflection, AD tombstone attribute recovery |
| [Retro](./Retro) | Windows (AD) | Easy | SMB guest access, RID cycling, shared-account password guessing, pre-created computer account default password, AD CS ESC1, strong certificate mapping bypass, Schannel/LDAP-shell auth |
| [Jeeves](./Jeeves) | Windows | Medium | Unauthenticated Jenkins Script Console RCE, KeePass cracking, pass-the-hash, NTFS Alternate Data Streams |
| [Redelegate](./Redelegate) | Windows (AD) | Hard | Anonymous FTP, KeePass cracking, SQL Server SID enumeration (SUSER_SID/SUSER_SNAME), password spraying, ACL abuse (ForceChangePassword, GenericAll), classic Kerberos Constrained Delegation, DCSync, pass-the-hash |
