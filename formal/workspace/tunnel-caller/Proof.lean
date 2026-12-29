import Std

namespace TunnelCaller

inductive ServiceRoute where
  | mcp
  | acp
  | files
  | computer
  deriving DecidableEq

inductive ServiceSuffix where
  | httpMcp
  | httpAcp
  | files
  | httpComputer
  deriving DecidableEq

def suffixTag : ServiceRoute → ServiceSuffix
  | .mcp => .httpMcp
  | .acp => .httpAcp
  | .files => .files
  | .computer => .httpComputer

def suffixText : ServiceSuffix → String
  | .httpMcp => "/http/mcp"
  | .httpAcp => "/http/acp"
  | .files => "/fs"
  | .httpComputer => "/http/computer"

def suffix (route : ServiceRoute) : String := suffixText (suffixTag route)

def servicePath (device service : String) (route : ServiceRoute) : String :=
  "/v1/devices/" ++ device ++ "/services/" ++ service ++ suffix route

theorem service_path_prefix_is_fixed (device service : String) (route : ServiceRoute) :
    servicePath device service route =
      "/v1/devices/" ++ device ++ "/services/" ++ service ++ suffix route := by
  rfl

theorem mcp_path_has_http_mcp_suffix (device service : String) :
    servicePath device service .mcp =
      "/v1/devices/" ++ device ++ "/services/" ++ service ++ "/http/mcp" := by
  rfl

theorem acp_path_has_http_acp_suffix (device service : String) :
    servicePath device service .acp =
      "/v1/devices/" ++ device ++ "/services/" ++ service ++ "/http/acp" := by
  rfl

theorem files_path_has_fs_suffix (device service : String) :
    servicePath device service .files =
      "/v1/devices/" ++ device ++ "/services/" ++ service ++ "/fs" := by
  rfl

theorem computer_path_has_http_computer_suffix (device service : String) :
    servicePath device service .computer =
      "/v1/devices/" ++ device ++ "/services/" ++ service ++ "/http/computer" := by
  rfl

end TunnelCaller
