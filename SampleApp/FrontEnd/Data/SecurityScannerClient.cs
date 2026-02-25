namespace FrontEnd.Data;

public class ScanResult
{
    public string? Message { get; set; }
    public bool IsThreat { get; set; }
}

public class SecurityScannerClient
{
    private readonly HttpClient _httpClient;
    private readonly ILogger<SecurityScannerClient> _logger;

    public SecurityScannerClient(HttpClient httpClient, ILogger<SecurityScannerClient> logger)
    {
        _httpClient = httpClient;
        _logger = logger;
    }

    public async Task<ScanResult?> ScanUrlAsync(string url)
    {
        var response = await _httpClient.PostAsJsonAsync("scan/url", new { Url = url });
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("URL scan request failed: {Status}", response.StatusCode);
            return null;
        }

        return await response.Content.ReadFromJsonAsync<ScanResult>();
    }

    public async Task<ScanResult?> ScanCodeAsync(string code)
    {
        var response = await _httpClient.PostAsJsonAsync("scan/code", new { Code = code });
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("Code scan request failed: {Status}", response.StatusCode);
            return null;
        }

        return await response.Content.ReadFromJsonAsync<ScanResult>();
    }

    public async Task<ScanResult?> ScanFileAsync(Stream fileStream, string fileName)
    {
        var content = new MultipartFormDataContent();
        content.Add(new StreamContent(fileStream), "file", fileName);
        var response = await _httpClient.PostAsync("scan/file", content);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("File scan request failed: {Status}", response.StatusCode);
            return null;
        }

        return await response.Content.ReadFromJsonAsync<ScanResult>();
    }
}
