#include "general.h"
#include "smbios.h"

UINT16 TableLength(SMBIOS_STRUCTURE_POINTER table)
{
    if (!table.Raw)
        return 0;

    char *ptr = (char *)(table.Raw + table.Hdr->Length);
    while ((*ptr != 0) || (*(ptr + 1) != 0))
        ptr++;

    return (UINT16)((UINTN)ptr - (UINTN)table.Raw + 2);
}

SMBIOS_STRUCTURE_POINTER FindTableByTypeAddr(UINT64 tableAddr, UINT8 type, UINTN index)
{
    SMBIOS_STRUCTURE_POINTER tbl;
    tbl.Raw = (UINT8 *)((UINTN)tableAddr);
    if (!tbl.Raw)
        return tbl;

    UINTN typeIdx = 0;
    while ((typeIdx != index) || (tbl.Hdr->Type != type))
    {
        if (tbl.Hdr->Type == SMBIOS_TYPE_END_OF_TABLE)
        {
            tbl.Raw = 0;
            return tbl;
        }

        if (tbl.Hdr->Type == type)
            typeIdx++;

        tbl.Raw = (UINT8 *)(tbl.Raw + TableLength(tbl));
    }

    return tbl;
}

SMBIOS_STRUCTURE_POINTER FindTableByType(SMBIOS_STRUCTURE_TABLE *entry, UINT8 type, UINTN index)
{
    return FindTableByTypeAddr((UINT64)entry->TableAddress, type, index);
}

UINTN StrSpaceLen(const char *text, UINTN maxLen)
{
    UINTN len = 0;

    if (maxLen > 0)
    {
        for (len = 0; len < maxLen; len++)
        {
            if (text[len] == 0)
                break;
        }

        while (len > 0 && (text[len - 1] == ' ' || text[len - 1] == 0))
            len--;
    }
    else
    {
        while (text[len])
            len++;
    }

    return len;
}

void EditString(SMBIOS_STRUCTURE_POINTER table, SMBIOS_STRING *field, const char *buf)
{
    if (!table.Raw || !buf || !field)
        return;

    UINT8 index = 1;
    char *astr = (char *)(table.Raw + table.Hdr->Length);

    while (index != *field)
    {
        if (*astr)
            index++;

        while (*astr != 0)
            astr++;
        astr++;

        if (*astr == 0)
        {
            if (*field == 0)
                astr[1] = 0;

            *field = index;

            if (index == 1)
                astr--;
            break;
        }
    }

    UINTN origLen = StrSpaceLen(astr, 0);
    UINTN newLen = StrSpaceLen(buf, 256);

    if (newLen == 0 || origLen == 0)
        return;

    UINTN copyLen = (newLen < origLen) ? newLen : origLen;
    CopyMem(astr, buf, copyLen);

    if (copyLen < origLen)
    {
        for (UINTN i = copyLen; i < origLen; i++)
            astr[i] = buf[i % newLen];
    }
}
