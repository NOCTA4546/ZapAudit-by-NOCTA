using System;
using System.Collections.Generic;
using System.Globalization;

namespace ZapAudit
{
    /// <summary>
    /// Живые метрики k6, собранные из потока `--out json`. Показывают, что
    /// именно происходит во время нагрузки: сколько запросов уже отправлено,
    /// с какой скоростью, сколько ошибок и какое время ответа.
    /// </summary>
    public sealed class K6LiveStats
    {
        private const int MaxSamples = 20000;
        private readonly List<double> _durations = new List<double>();

        public long Requests;
        public long Failed;
        public int Vus;
        public double SumMs;
        public long DataSent;
        public long DataReceived;

        public double AverageMs
        {
            get { return _durations.Count == 0 ? 0 : SumMs / _durations.Count; }
        }

        public double FailedRate
        {
            get { return Requests == 0 ? 0 : Math.Max(0, Math.Min(1, (double)Failed / Requests)); }
        }

        public void Reset()
        {
            Requests = 0;
            Failed = 0;
            Vus = 0;
            SumMs = 0;
            DataSent = 0;
            DataReceived = 0;
            _durations.Clear();
        }

        /// <summary>Добавляет длительность одного запроса (мс). Хранится выборка
        /// ограниченного размера — процентили нужны только для живого индикатора.</summary>
        public void AddDuration(double durationMs)
        {
            if (durationMs < 0 || double.IsNaN(durationMs) || double.IsInfinity(durationMs))
            {
                return;
            }
            SumMs += durationMs;
            if (_durations.Count < MaxSamples)
            {
                _durations.Add(durationMs);
            }
        }

        public double Percentile(double percent)
        {
            if (_durations.Count == 0)
            {
                return 0;
            }
            List<double> sorted = new List<double>(_durations);
            sorted.Sort();
            double rank = percent / 100.0 * (sorted.Count - 1);
            int index = (int)Math.Round(rank);
            if (index < 0)
            {
                index = 0;
            }
            if (index >= sorted.Count)
            {
                index = sorted.Count - 1;
            }
            return sorted[index];
        }

        public double Rps(TimeSpan elapsed)
        {
            double seconds = elapsed.TotalSeconds;
            return seconds <= 0 ? 0 : Requests / seconds;
        }
    }

    /// <summary>
    /// Разбор строк JSON-потока k6. Одна строка — одна точка метрики; чистая
    /// функция, поэтому проверяется самотестом без запуска k6.
    /// </summary>
    public static class K6LiveReader
    {
        public static void Consume(string line, K6LiveStats stats)
        {
            if (stats == null || string.IsNullOrEmpty(line) ||
                line.IndexOf("\"type\":\"Point\"", StringComparison.Ordinal) < 0)
            {
                return;
            }

            string metric = ReadString(line, "\"metric\":\"");
            if (metric == "")
            {
                return;
            }
            double value = ReadNumber(line, "\"value\":");

            if (metric == "http_reqs")
            {
                stats.Requests += Math.Max(1, (long)value);
            }
            else if (metric == "http_req_failed")
            {
                if (value >= 0.5)
                {
                    stats.Failed++;
                }
            }
            else if (metric == "http_req_duration")
            {
                stats.AddDuration(value);
            }
            else if (metric == "vus" || metric == "vus_max")
            {
                int vus = (int)value;
                if (vus > stats.Vus)
                {
                    stats.Vus = vus;
                }
            }
            else if (metric == "data_sent")
            {
                stats.DataSent += Math.Max(0, (long)value);
            }
            else if (metric == "data_received")
            {
                stats.DataReceived += Math.Max(0, (long)value);
            }
        }

        private static string ReadString(string line, string prefix)
        {
            int start = line.IndexOf(prefix, StringComparison.Ordinal);
            if (start < 0)
            {
                return "";
            }
            start += prefix.Length;
            int end = line.IndexOf('"', start);
            return end < 0 ? "" : line.Substring(start, end - start);
        }

        private static double ReadNumber(string line, string prefix)
        {
            int start = line.IndexOf(prefix, StringComparison.Ordinal);
            if (start < 0)
            {
                return 0;
            }
            start += prefix.Length;
            int end = start;
            while (end < line.Length)
            {
                char c = line[end];
                if (c == ',' || c == '}' || c == ']')
                {
                    break;
                }
                end++;
            }
            double value;
            if (double.TryParse(line.Substring(start, end - start).Trim(),
                NumberStyles.Float, CultureInfo.InvariantCulture, out value))
            {
                return value;
            }
            return 0;
        }
    }
}
