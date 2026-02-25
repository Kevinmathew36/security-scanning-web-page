using Microsoft.AspNetCore.OpenApi;
using Scalar.AspNetCore;

// records used by scanning endpoints
internal record ScanUrlRequest(string Url);
internal record ScanCodeRequest(string Code);
internal record ScanResult(string Message, bool IsThreat);
internal record WeatherForecast(DateOnly Date, int TemperatureC, string? Summary)
{
    public int TemperatureF => 32 + (int)(TemperatureC / 0.5556);
}

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi(options =>
{
    // current workaround for port forwarding in codespaces
    // https://github.com/dotnet/aspnetcore/issues/57332
    options.AddDocumentTransformer((document, context, ct) =>
    {
        document.Servers = [];
        return Task.CompletedTask;
    });
});

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseHttpsRedirection();

var summaries = new[]
{
    "Freezing", "Bracing", "Chilly", "Cool", "Mild", "Warm", "Balmy", "Hot", "Sweltering", "Scorching"
};

app.MapGet("/weatherforecast", () =>
{
    var forecast = Enumerable.Range(1, 5).Select(index =>
        new WeatherForecast
        (
            DateOnly.FromDateTime(DateTime.Now.AddDays(index)),
            Random.Shared.Next(-20, 55),
            summaries[Random.Shared.Next(summaries.Length)]
        ))
        .ToArray();
    return forecast;
})
.WithName("GetWeatherForecast");

// file upload scanning endpoint
app.MapPost("/scan/file", async (HttpRequest request) =>
{
    if (!request.HasFormContentType)
        return Results.BadRequest("Missing form data");

    var form = await request.ReadFormAsync();
    var file = form.Files.GetFile("file");
    if (file == null)
        return Results.BadRequest("No file uploaded");

    // perform a very simple "scan" (placeholder)
    string message = $"Received {file.FileName} ({file.Length} bytes)";
    bool threat = false;
    return Results.Ok(new ScanResult(message, threat));
});

// URL scanning endpoint
app.MapPost("/scan/url", (ScanUrlRequest req) =>
{
    bool threat = !string.IsNullOrWhiteSpace(req.Url) && req.Url.Contains("malware", StringComparison.OrdinalIgnoreCase);
    var msg = threat ? "Potential threat detected in URL." : "URL looks safe.";
    return Results.Ok(new ScanResult(msg, threat));
});

// code snippet scanning endpoint
app.MapPost("/scan/code", (ScanCodeRequest req) =>
{
    bool threat = !string.IsNullOrWhiteSpace(req.Code) && req.Code.Contains("eval(", StringComparison.OrdinalIgnoreCase);
    var msg = threat ? "Potential unsafe code detected." : "Code appears safe.";
    return Results.Ok(new ScanResult(msg, threat));
});

app.Run();
