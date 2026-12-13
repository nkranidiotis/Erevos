
import "pe"

rule PE_Debug_Record_Indicator : informational {
    meta:
        description = "A CodeView marker may be useful for identifying build artifacts."
    strings:
        $marker = "RSDS"
    condition:
        pe.is_pe and $marker
}

rule PE_Requested_Execution_Level_Text : informational {
    meta:
        description = "A Windows manifest marker is present somewhere in the file."
    strings:
        $manifest = "requestedExecutionLevel" ascii wide
    condition:
        pe.is_pe and $manifest
}
