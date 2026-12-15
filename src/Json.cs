using System;
using System.Collections.Generic;
using System.Web.Script.Serialization;

namespace ZapAudit
{
    public static class Json
    {
        private static readonly JavaScriptSerializer Serializer = new JavaScriptSerializer();

        static Json()
        {
            Serializer.MaxJsonLength = 32 * 1024 * 1024;
            Serializer.RecursionLimit = 200;
        }

        public static object Parse(string text)
        {
            return Serializer.DeserializeObject(text);
        }

        public static string Write(object value)
        {
            return Serializer.Serialize(value);
        }

        public static Dictionary<string, object> Object(object value)
        {
            return value as Dictionary<string, object>;
        }

        public static object[] Array(object value)
        {
            return value as object[];
        }

        public static string Str(Dictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key) || obj[key] == null)
            {
                return "";
            }
            return Convert.ToString(obj[key]);
        }

        public static int Int(Dictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key) || obj[key] == null)
            {
                return 0;
            }
            int result;
            int.TryParse(Convert.ToString(obj[key]), out result);
            return result;
        }

        public static long Long(Dictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key) || obj[key] == null)
            {
                return 0;
            }
            long result;
            long.TryParse(Convert.ToString(obj[key]), out result);
            return result;
        }

        public static bool Bool(Dictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key) || obj[key] == null)
            {
                return false;
            }
            bool result;
            bool.TryParse(Convert.ToString(obj[key]), out result);
            return result;
        }

        public static string Escape(string value)
        {
            if (value == null)
            {
                return "";
            }

            System.Text.StringBuilder sb = new System.Text.StringBuilder(value.Length + 16);
            foreach (char c in value)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32)
                        {
                            sb.Append("\\u").Append(((int)c).ToString("x4"));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            return sb.ToString();
        }
    }
}
